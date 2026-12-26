# InvoiceBound (proof of concept)

Early proof of concept, **unaudited**, not deployed on X1, not for real funds.

An AI agent can only pay EIP-712 signed invoices inside the owner's policy.

## Run

Requires Git and Foundry.

```bash
git clone --depth 1 --branch v5.0.2 https://github.com/OpenZeppelin/openzeppelin-contracts lib/openzeppelin-contracts
git clone --depth 1 --branch v1.9.4 https://github.com/foundry-rs/forge-std lib/forge-std
forge test
```

## Behaviour

- Bad signature, wrong signer, wrong caller or paused vault: revert.
- Policy denial: returns `false` and emits `PaymentDenied`.
- Each (payee, invoice ID) pair settles once.

## Known limits

- Native coin only; EOA signers only.
- The daily cap follows UTC days (reset 07:00 WIB), so up to twice the cap can be spent around the reset.
- The owner is immutable: no ownership transfer or lost-owner-key recovery yet. The owner can withdraw funds, even while paused.
- Built with AI assistance. Based on the policy model of LumenGuard.
