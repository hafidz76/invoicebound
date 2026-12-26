// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title PolicyVault - early proof of concept, UNAUDITED. Do not use with real funds.
/// @notice An agent (executor) can only pay signed invoices inside the owner's policy.
/// @dev Native coin only. Signers are EOAs (no ERC-1271).
contract PolicyVault is EIP712, ReentrancyGuard {
    struct Invoice {
        address payee;
        address token; // address(0) = native coin
        uint256 amount;
        bytes32 invoiceId;
        uint256 expiry;
    }

    enum Denial {
        UnsupportedToken,
        ZeroAmount,
        Expired,
        PayeeNotAllowed,
        AlreadyPaid,
        OverPerTxCap,
        OverDailyCap,
        InsufficientBalance
    }

    bytes32 public constant INVOICE_TYPEHASH = keccak256(
        "Invoice(address payee,address token,uint256 amount,bytes32 invoiceId,uint256 expiry)"
    );

    address public immutable owner;
    address public executor;
    uint256 public perTxCap;
    uint256 public dailyCap;
    bool public paused;

    mapping(address => bool) public allowedPayee;
    mapping(address => address) public merchantPayee; // signer => the only payee it may bill for
    mapping(address => mapping(bytes32 => bool)) public settled; // payee => invoiceId
    mapping(uint256 => uint256) public spentOnDay; // UTC day => amount

    event PaymentSettled(address indexed payee, bytes32 indexed invoiceId, uint256 amount);
    event PaymentDenied(address indexed payee, bytes32 indexed invoiceId, uint256 amount, Denial reason);
    event ExecutorChanged(address executor);
    event CapsChanged(uint256 perTxCap, uint256 dailyCap);
    event PayeeChanged(address payee, bool allowed);
    event MerchantChanged(address signer, address payee);
    event PausedChanged(bool paused);
    event Withdrawn(address to, uint256 amount);

    error NotOwner();
    error NotExecutor();
    error IsPaused();
    error UnauthorizedSigner();
    error InvalidRole();
    error ZeroAddress();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address executor_, uint256 perTxCap_, uint256 dailyCap_) EIP712("InvoiceBound", "1") {
        owner = msg.sender;
        _setExecutor(executor_);
        _setCaps(perTxCap_, dailyCap_);
    }

    receive() external payable {}

    // ---------- Agent ----------

    /// @return paid false when the policy denies (no revert, so the event is kept)
    function requestPayment(Invoice calldata inv, bytes calldata signature)
        external
        nonReentrant
        returns (bool paid)
    {
        // Access and authenticity problems revert.
        if (msg.sender != executor) revert NotExecutor();
        if (paused) revert IsPaused();
        address signer = ECDSA.recover(hashInvoice(inv), signature);
        if (signer != owner && (inv.payee == address(0) || merchantPayee[signer] != inv.payee)) {
            revert UnauthorizedSigner();
        }

        // Policy problems return false and emit a reason.
        uint256 day = block.timestamp / 1 days;
        uint256 spent = spentOnDay[day];

        if (inv.token != address(0)) return _deny(inv, Denial.UnsupportedToken);
        if (inv.amount == 0) return _deny(inv, Denial.ZeroAmount);
        if (block.timestamp >= inv.expiry) return _deny(inv, Denial.Expired);
        if (!allowedPayee[inv.payee]) return _deny(inv, Denial.PayeeNotAllowed);
        if (settled[inv.payee][inv.invoiceId]) return _deny(inv, Denial.AlreadyPaid);
        if (inv.amount > perTxCap) return _deny(inv, Denial.OverPerTxCap);
        if (spent >= dailyCap || inv.amount > dailyCap - spent) return _deny(inv, Denial.OverDailyCap);
        if (inv.amount > address(this).balance) return _deny(inv, Denial.InsufficientBalance);

        // Effects first, interaction last.
        settled[inv.payee][inv.invoiceId] = true;
        spentOnDay[day] = spent + inv.amount;
        emit PaymentSettled(inv.payee, inv.invoiceId, inv.amount);

        (bool ok,) = inv.payee.call{value: inv.amount}("");
        if (!ok) revert TransferFailed(); // rolls back everything above
        return true;
    }

    function hashInvoice(Invoice calldata inv) public view returns (bytes32) {
        // The EIP-712 domain binds the signature to this chain and this vault.
        return _hashTypedDataV4(
            keccak256(
                abi.encode(INVOICE_TYPEHASH, inv.payee, inv.token, inv.amount, inv.invoiceId, inv.expiry)
            )
        );
    }

    function _deny(Invoice calldata inv, Denial reason) private returns (bool) {
        emit PaymentDenied(inv.payee, inv.invoiceId, inv.amount, reason);
        return false;
    }

    // ---------- Owner ----------

    function setExecutor(address executor_) external onlyOwner {
        _setExecutor(executor_);
    }

    function setCaps(uint256 perTxCap_, uint256 dailyCap_) external onlyOwner {
        _setCaps(perTxCap_, dailyCap_);
    }

    function setPayee(address payee, bool allowed) external onlyOwner {
        if (payee == address(0)) revert ZeroAddress();
        allowedPayee[payee] = allowed;
        emit PayeeChanged(payee, allowed);
    }

    /// @notice Set payee to address(0) to remove a merchant signer.
    function setMerchant(address signer, address payee) external onlyOwner {
        if (signer == address(0)) revert ZeroAddress();
        if (signer == executor) revert InvalidRole(); // the agent must never sign invoices
        merchantPayee[signer] = payee;
        emit MerchantChanged(signer, payee);
    }

    function setPaused(bool paused_) external onlyOwner {
        paused = paused_;
        emit PausedChanged(paused_);
    }

    /// @notice Recovery: the owner can always take funds back, even while paused.
    function withdraw(address payable to, uint256 amount) external onlyOwner nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        emit Withdrawn(to, amount);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    function _setExecutor(address executor_) private {
        if (executor_ == address(0)) revert ZeroAddress();
        if (executor_ == owner || merchantPayee[executor_] != address(0)) revert InvalidRole();
        executor = executor_;
        emit ExecutorChanged(executor_);
    }

    function _setCaps(uint256 perTxCap_, uint256 dailyCap_) private {
        perTxCap = perTxCap_;
        dailyCap = dailyCap_;
        emit CapsChanged(perTxCap_, dailyCap_);
    }
}
