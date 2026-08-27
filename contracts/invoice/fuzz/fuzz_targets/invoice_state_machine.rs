#![no_main]

use access_control::MIN_ADMIN_TRANSFER_TIMELOCK_LEDGERS;
use invoice_contract::{InvoiceContract, InvoiceContractClient, Status};
use libfuzzer_sys::fuzz_target;
use soroban_sdk::{
    symbol_short,
    testutils::Address as _,
    Address, Env, String, Vec as SorobanVec,
};
use std::vec::Vec;

const MAX_STEPS: usize = 48;
const MAX_DISCOUNT_BPS: u32 = 10_000;
const DUE_DATE: u64 = 1_900_000_000;

#[derive(Clone)]
struct ModelInvoice {
    id: u64,
    owner: usize,
    amount: i128,
    due_date: u64,
    status: Status,
    tokenized: bool,
    discount_rate: Option<u32>,
    approved: Option<usize>,
}

struct Harness {
    env: Env,
    client: InvoiceContractClient<'static>,
    admin: Address,
    accounts: Vec<Address>,
    invoices: Vec<ModelInvoice>,
}

impl Harness {
    fn new() -> Self {
        let env = Env::default();
        env.mock_all_auths();

        let contract_id = env.register(InvoiceContract, ());
        let client = InvoiceContractClient::new(&env, &contract_id);
        let admin = Address::generate(&env);
        let mut signers = SorobanVec::new(&env);
        signers.push_back(admin.clone());
        client.initialize(&signers, &1u32, &MIN_ADMIN_TRANSFER_TIMELOCK_LEDGERS);

        let accounts = vec![
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
            Address::generate(&env),
        ];

        Self {
            env,
            client,
            admin,
            accounts,
            invoices: Vec::new(),
        }
    }

    fn apply(&mut self, opcode: u8, selector: u8, payload: u8) {
        match decode_opcode(opcode) {
            // mint
            0 => self.mint(selector, payload),
            // mint with an amount that must be rejected
            1 => self.invalid_mint(selector, payload),
            // transfer
            2 => self.transfer(selector, payload),
            // transfer with a signer other than the recorded owner
            3 => self.invalid_transfer(selector, payload),
            // fund
            4 => self.fund(selector, payload),
            // fund with a discount rate at or above 100%
            5 => self.invalid_fund(selector),
            // settle
            6 => self.update_status(selector, Status::Settled),
            // mark defaulted
            7 => self.update_status(selector, Status::Defaulted),
            // approve
            8 => self.approve(selector, payload),
            // transfer_from
            9 => self.transfer_from(selector, payload),
            // re-initialization must not reset existing state
            _ => self.reinitialize(),
        }
    }

    fn mint(&mut self, selector: u8, payload: u8) {
        let owner = self.account(selector);
        let amount = i128::from(payload) + 1;
        let due_date = DUE_DATE + u64::from(payload);
        let metadata = String::from_str(&self.env, "fuzz");
        let id = self.client.mint(
            &owner,
            &amount,
            &symbol_short!("MAIZE"),
            &due_date,
            &metadata,
        );

        self.invoices.push(ModelInvoice {
            id,
            owner: self.account_index(selector),
            amount,
            due_date,
            status: Status::Pending,
            tokenized: false,
            discount_rate: None,
            approved: None,
        });
    }

    fn invalid_mint(&mut self, selector: u8, payload: u8) {
        let rejected_amount = match payload % 3 {
            0 => 0,
            1 => -1,
            _ => i128::MIN,
        };
        let before = self.client.total_minted();
        let owner = self.account(selector);
        let metadata = String::from_str(&self.env, "fuzz");
        let _ = self.client.try_mint(
            &owner,
            &rejected_amount,
            &symbol_short!("MAIZE"),
            &DUE_DATE,
            &metadata,
        );
        assert_eq!(self.client.total_minted(), before);
    }

    fn transfer(&mut self, selector: u8, payload: u8) {
        let Some(index) = self.invoice_index(selector) else {
            return;
        };
        let invoice = self.invoices[index].clone();
        let from = self.account_at(invoice.owner);
        let to_index = self.other_account_index(invoice.owner, payload);
        let to = self.account_at(to_index);
        let _ = self.client.try_transfer(&from, &to, &invoice.id);

        // Settled invoices are the only records which cannot be transferred.
        if invoice.status != Status::Settled {
            self.invoices[index].owner = to_index;
            self.invoices[index].approved = None;
        }
    }

    fn invalid_transfer(&mut self, selector: u8, payload: u8) {
        let Some(index) = self.invoice_index(selector) else {
            return;
        };
        let invoice = self.invoices[index].clone();
        let non_owner = self.account_at(self.other_account_index(invoice.owner, payload));
        let to = self.account_at(self.other_account_index(invoice.owner, payload.wrapping_add(1)));
        let _ = self.client.try_transfer(&non_owner, &to, &invoice.id);
    }

    fn fund(&mut self, selector: u8, payload: u8) {
        let Some(index) = self.invoice_index(selector) else {
            return;
        };
        let invoice = self.invoices[index].clone();
        let discount_rate = u32::from(payload) % MAX_DISCOUNT_BPS;
        let _ = self.client.try_fund(&self.admin, &invoice.id, &discount_rate);

        if invoice.status == Status::Pending {
            self.invoices[index].status = Status::Funded;
            self.invoices[index].tokenized = true;
            self.invoices[index].discount_rate = Some(discount_rate);
        }
    }

    fn invalid_fund(&mut self, selector: u8) {
        let invoice_id = self
            .invoice_index(selector)
            .map(|index| self.invoices[index].id)
            .unwrap_or_else(|| self.client.total_minted().saturating_add(1));
        let _ = self
            .client
            .try_fund(&self.admin, &invoice_id, &MAX_DISCOUNT_BPS);
    }

    fn update_status(&mut self, selector: u8, status: Status) {
        let Some(index) = self.invoice_index(selector) else {
            return;
        };
        let invoice = self.invoices[index].clone();
        let _ = self
            .client
            .try_update_status(&self.admin, &invoice.id, &status);

        let allowed = matches!(
            (invoice.status, status),
            (Status::Funded, Status::Settled)
                | (Status::Pending, Status::Defaulted)
                | (Status::Funded, Status::Defaulted)
        );
        if allowed {
            self.invoices[index].status = status;
        }
    }

    fn approve(&mut self, selector: u8, payload: u8) {
        let Some(index) = self.invoice_index(selector) else {
            return;
        };
        let invoice = self.invoices[index].clone();
        let owner = self.account_at(invoice.owner);
        let spender_index = self.other_account_index(invoice.owner, payload);
        let spender = self.account_at(spender_index);
        let _ = self.client.try_approve(&owner, &spender, &invoice.id);

        if invoice.tokenized {
            self.invoices[index].approved = Some(spender_index);
        }
    }

    fn transfer_from(&mut self, selector: u8, payload: u8) {
        let Some(index) = self.invoice_index(selector) else {
            return;
        };
        let invoice = self.invoices[index].clone();
        let from = self.account_at(invoice.owner);
        let to_index = self.other_account_index(invoice.owner, payload);
        let to = self.account_at(to_index);
        let spender_index = invoice
            .approved
            .unwrap_or_else(|| self.other_account_index(invoice.owner, payload.wrapping_add(1)));
        let spender = self.account_at(spender_index);
        let _ = self
            .client
            .try_transfer_from(&spender, &from, &to, &invoice.id);

        if invoice.tokenized && invoice.approved.is_some() && invoice.status != Status::Settled {
            self.invoices[index].owner = to_index;
            self.invoices[index].approved = None;
        }
    }

    fn reinitialize(&mut self) {
        let mut signers = SorobanVec::new(&self.env);
        signers.push_back(self.admin.clone());
        let _ = self.client.try_initialize(
            &signers,
            &1u32,
            &MIN_ADMIN_TRANSFER_TIMELOCK_LEDGERS,
        );
    }

    fn assert_storage_invariants(&self) {
        assert_eq!(self.client.total_minted(), self.invoices.len() as u64);

        for invoice in &self.invoices {
            let stored = self.client.get_invoice(&invoice.id);
            let expected_owner = self.account_at(invoice.owner);

            assert_eq!(stored.id, invoice.id);
            assert!(stored.amount > 0, "minted invoice must have a positive amount");
            assert_eq!(stored.amount, invoice.amount);
            assert_eq!(stored.owner, expected_owner);
            assert_eq!(self.client.owner_of(&invoice.id), expected_owner);
            assert_eq!(stored.status, invoice.status);
            assert_eq!(self.client.status_of(&invoice.id), invoice.status);
            assert_eq!(self.client.is_tokenized(&invoice.id), invoice.tokenized);

            if invoice.tokenized {
                let token = self.client.get_invoice_token(&invoice.id);
                assert_eq!(token.invoice_id, invoice.id);
                assert_eq!(token.face_value, invoice.amount);
                assert_eq!(token.due_date, invoice.due_date);
                assert_eq!(token.discount_rate, invoice.discount_rate.unwrap());
                assert_eq!(self.client.get_invoice_token_owner(&invoice.id), expected_owner);
            }
        }
    }

    fn invoice_index(&self, selector: u8) -> Option<usize> {
        (!self.invoices.is_empty()).then_some(usize::from(selector) % self.invoices.len())
    }

    fn account_index(&self, selector: u8) -> usize {
        usize::from(selector) % self.accounts.len()
    }

    fn other_account_index(&self, owner: usize, selector: u8) -> usize {
        (owner + 1 + usize::from(selector) % (self.accounts.len() - 1)) % self.accounts.len()
    }

    fn account(&self, selector: u8) -> Address {
        self.account_at(self.account_index(selector))
    }

    fn account_at(&self, index: usize) -> Address {
        self.accounts[index].clone()
    }
}

fn decode_opcode(byte: u8) -> u8 {
    match byte {
        b'm' => 0,
        b'z' => 1,
        b't' => 2,
        b'x' => 3,
        b'f' => 4,
        b'b' => 5,
        b's' => 6,
        b'd' => 7,
        b'a' => 8,
        b'p' => 9,
        b'i' => 10,
        other => other % 11,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut harness = Harness::new();

    for operation in data.chunks_exact(3).take(MAX_STEPS) {
        harness.apply(operation[0], operation[1], operation[2]);
        harness.assert_storage_invariants();
    }
});
