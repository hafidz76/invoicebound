// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {PolicyVault} from "../src/PolicyVault.sol";

contract Reenterer {
    PolicyVault vault;
    bytes payload;
    bool public reentryBlocked;

    function arm(PolicyVault v, bytes calldata p) external {
        vault = v;
        payload = p;
    }

    // Also registered as executor, so only the guard can stop the second call.
    function run(PolicyVault.Invoice calldata inv, bytes calldata sig) external {
        vault.requestPayment(inv, sig);
    }

    receive() external payable {
        (bool ok,) = address(vault).call(payload);
        reentryBlocked = !ok;
    }
}

contract PolicyVaultTest is Test {
    PolicyVault vault;
    address agent = makeAddr("agent");
    address shop = makeAddr("shop");
    address signer;
    uint256 signerKey;

    function setUp() public {
        (signer, signerKey) = makeAddrAndKey("merchant");
        vault = new PolicyVault(agent, 5 ether, 8 ether);
        vault.setPayee(shop, true);
        vault.setMerchant(signer, shop);
        vm.deal(address(vault), 100 ether);
    }

    function _inv(bytes32 id, uint256 amount) internal view returns (PolicyVault.Invoice memory) {
        return PolicyVault.Invoice(shop, address(0), amount, id, block.timestamp + 1 hours);
    }

    function _sign(PolicyVault.Invoice memory inv, uint256 key) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, vault.hashInvoice(inv));
        return abi.encodePacked(r, s, v);
    }

    function _pay(PolicyVault.Invoice memory inv) internal returns (bool) {
        bytes memory sig = _sign(inv, signerKey);
        vm.prank(agent);
        return vault.requestPayment(inv, sig);
    }

    function _expectDenied(PolicyVault.Invoice memory inv, PolicyVault.Denial reason) internal {
        uint256 before = address(vault).balance;
        bytes memory sig = _sign(inv, signerKey);
        vm.expectEmit(address(vault));
        emit PolicyVault.PaymentDenied(inv.payee, inv.invoiceId, inv.amount, reason);
        vm.prank(agent);
        assertFalse(vault.requestPayment(inv, sig));
        assertEq(address(vault).balance, before);
    }

    function test_paysValidInvoice() public {
        assertTrue(_pay(_inv("a", 1 ether)));
        assertEq(shop.balance, 1 ether);
    }

    function test_replayBlockedEvenWhenResigned() public {
        _pay(_inv("a", 1 ether));
        _expectDenied(_inv("a", 2 ether), PolicyVault.Denial.AlreadyPaid);
    }

    function test_perTxCap() public {
        _expectDenied(_inv("a", 6 ether), PolicyVault.Denial.OverPerTxCap);
    }

    function test_dailyCapAndReset() public {
        _pay(_inv("a", 5 ether));
        _expectDenied(_inv("b", 4 ether), PolicyVault.Denial.OverDailyCap);
        vm.warp(block.timestamp + 1 days);
        assertTrue(_pay(_inv("b", 4 ether)));
    }

    function test_loweringCapBelowSpentDoesNotRevert() public {
        _pay(_inv("a", 5 ether));
        vault.setCaps(5 ether, 1 ether);
        _expectDenied(_inv("b", 1), PolicyVault.Denial.OverDailyCap);
    }

    function test_expired() public {
        PolicyVault.Invoice memory inv = _inv("a", 1 ether);
        vm.warp(inv.expiry);
        _expectDenied(inv, PolicyVault.Denial.Expired);
    }

    function test_payeeRemoved() public {
        vault.setPayee(shop, false);
        _expectDenied(_inv("a", 1 ether), PolicyVault.Denial.PayeeNotAllowed);
    }

    function test_tokenZeroAmountAndBalance() public {
        PolicyVault.Invoice memory inv = _inv("a", 1 ether);
        inv.token = address(1);
        _expectDenied(inv, PolicyVault.Denial.UnsupportedToken);
        _expectDenied(_inv("b", 0), PolicyVault.Denial.ZeroAmount);
        vm.deal(address(vault), 0);
        _expectDenied(_inv("c", 1 ether), PolicyVault.Denial.InsufficientBalance);
    }

    function test_agentCannotSignOwnInvoice() public {
        (address bot, uint256 botKey) = makeAddrAndKey("bot");
        vault.setExecutor(bot);
        PolicyVault.Invoice memory inv = _inv("a", 1 ether);
        bytes memory sig = _sign(inv, botKey);
        vm.expectRevert(PolicyVault.UnauthorizedSigner.selector);
        vm.prank(bot);
        vault.requestPayment(inv, sig);
        vm.expectRevert(PolicyVault.InvalidRole.selector);
        vault.setMerchant(bot, shop);
    }

    function test_merchantCannotBillAnotherPayee() public {
        PolicyVault.Invoice memory inv = _inv("a", 1 ether);
        inv.payee = makeAddr("other");
        vault.setPayee(inv.payee, true);
        bytes memory sig = _sign(inv, signerKey);
        vm.expectRevert(PolicyVault.UnauthorizedSigner.selector);
        vm.prank(agent);
        vault.requestPayment(inv, sig);
    }

    function test_tamperedAmountReverts() public {
        PolicyVault.Invoice memory inv = _inv("a", 1 ether);
        bytes memory sig = _sign(inv, signerKey);
        inv.amount = 5 ether;
        vm.expectRevert(PolicyVault.UnauthorizedSigner.selector);
        vm.prank(agent);
        vault.requestPayment(inv, sig);
    }

    function test_onlyExecutorAndPause() public {
        PolicyVault.Invoice memory inv = _inv("a", 1 ether);
        bytes memory sig = _sign(inv, signerKey);
        vm.expectRevert(PolicyVault.NotExecutor.selector);
        vault.requestPayment(inv, sig);
        vault.setPaused(true);
        vm.expectRevert(PolicyVault.IsPaused.selector);
        vm.prank(agent);
        vault.requestPayment(inv, sig);
    }

    function test_agentCannotAdminister() public {
        vm.startPrank(agent);
        vm.expectRevert(PolicyVault.NotOwner.selector);
        vault.setCaps(100 ether, 100 ether);
        vm.expectRevert(PolicyVault.NotOwner.selector);
        vault.withdraw(payable(agent), 1 ether);
    }

    function test_reentrancyBlocked() public {
        Reenterer r = new Reenterer();
        vault.setExecutor(address(r));
        vault.setPayee(address(r), true);
        vault.setMerchant(signer, address(r));
        PolicyVault.Invoice memory a = _inv("a", 1 ether);
        PolicyVault.Invoice memory b = _inv("b", 1 ether);
        a.payee = b.payee = address(r);
        r.arm(vault, abi.encodeCall(vault.requestPayment, (b, _sign(b, signerKey))));
        r.run(a, _sign(a, signerKey));
        assertTrue(r.reentryBlocked());
        assertEq(address(r).balance, 1 ether);
    }

    function testFuzz_neverExceedsDailyCap(uint96[8] calldata amounts) public {
        for (uint256 i; i < amounts.length; i++) {
            _pay(_inv(bytes32(i), bound(amounts[i], 0, 10 ether)));
        }
        assertLe(shop.balance, 8 ether);
    }

    function test_zeroAddressConfigurationReverts() public {
        vm.expectRevert(PolicyVault.ZeroAddress.selector);
        vault.setExecutor(address(0));
        vm.expectRevert(PolicyVault.ZeroAddress.selector);
        vault.setPayee(address(0), true);
        vm.expectRevert(PolicyVault.ZeroAddress.selector);
        vault.setMerchant(address(0), shop);
        vm.expectRevert(PolicyVault.ZeroAddress.selector);
        vault.withdraw(payable(address(0)), 1 ether);
    }

    function test_ownerSignedInvoicePays() public {
        (address ownerAddr, uint256 ownerKey) = makeAddrAndKey("owner2");
        vm.prank(ownerAddr);
        PolicyVault owned = new PolicyVault(agent, 5 ether, 8 ether);
        vm.startPrank(ownerAddr);
        owned.setPayee(shop, true);
        vm.stopPrank();
        vm.deal(address(owned), 10 ether);
        PolicyVault.Invoice memory inv = PolicyVault.Invoice(
            shop, address(0), 1 ether, bytes32("owner"), block.timestamp + 1 hours
        );
        (uint8 v, bytes32 r, bytes32 sigS) = vm.sign(ownerKey, owned.hashInvoice(inv));
        vm.prank(agent);
        assertTrue(owned.requestPayment(inv, abi.encodePacked(r, sigS, v)));
    }

    function test_merchantRemovalAndWithdrawWhilePaused() public {
        vault.setMerchant(signer, address(0));
        PolicyVault.Invoice memory inv = _inv("a", 1 ether);
        bytes memory sig = _sign(inv, signerKey);
        vm.expectRevert(PolicyVault.UnauthorizedSigner.selector);
        vm.prank(agent);
        vault.requestPayment(inv, sig);
        vault.setPaused(true);
        address payable recipient = payable(makeAddr("recipient"));
        vault.withdraw(recipient, 2 ether);
        assertEq(recipient.balance, 2 ether);
    }

    function test_signatureDoesNotReplayAcrossVaults() public {
        PolicyVault other = new PolicyVault(agent, 5 ether, 8 ether);
        other.setPayee(shop, true);
        other.setMerchant(signer, shop);
        vm.deal(address(other), 10 ether);
        PolicyVault.Invoice memory inv = _inv("a", 1 ether);
        bytes memory sig = _sign(inv, signerKey); // signed for `vault`, not `other`
        vm.expectRevert(PolicyVault.UnauthorizedSigner.selector);
        vm.prank(agent);
        other.requestPayment(inv, sig);
    }
}
