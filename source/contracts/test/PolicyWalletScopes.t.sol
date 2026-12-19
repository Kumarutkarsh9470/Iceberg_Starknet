// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {PolicyWallet} from "../src/PolicyWallet.sol";

/// A vault of fixed 0.1 ETH notes that accepts every deposit.
contract NoteVault {
    function denomination() external pure returns (uint256) { return 0.1 ether; }
    function deposit(uint256, bytes calldata) external payable {}
}

function _venues() pure returns (PolicyWallet.VenueInit memory s) {}

/// Roadmap 4.3 (scoped session keys) and 4.2 (rolling 24-hour limit, aggregate ceiling, a raised delay reaching
/// queued calls).
contract PolicyWalletScopesTest is Test {
    uint8 constant PAY = 1;
    uint8 constant SWAP = 2;
    uint8 constant WRAP = 4;
    uint8 constant LEND = 8;
    uint8 constant VAULT = 16;

    PolicyWallet wallet;
    NoteVault vault;
    address owner = makeAddr("owner");
    address sessionKey = makeAddr("sessionKey");
    address payKey = makeAddr("payKey");
    address vaultKey = makeAddr("vaultKey");
    address guardian = makeAddr("guardian");
    address bob = makeAddr("bob");
    address attacker = makeAddr("attacker");

    function setUp() public {
        vm.warp(1_800_000_000);
        wallet = new PolicyWallet(owner, address(0), 0, 0, 0, new address[](0), 0, address(0), 0,
                                  new PolicyWallet.TokenInit[](0), _venues());
        vault = new NoteVault();
        vm.deal(address(wallet), 100 ether);
        vm.startPrank(owner);
        wallet.setRecipient(bob, true);
        wallet.setSession(sessionKey, uint64(block.timestamp + 30 days), 2 ether, 5 ether);
        wallet.setGuardian(guardian);
        wallet.setPrivateVault(address(vault), 1 ether);
        wallet.setScopedKey(payKey, PAY, uint64(block.timestamp + 7 days), 0.5 ether, 1 ether);
        wallet.setScopedKey(vaultKey, VAULT, uint64(block.timestamp + 7 days), 0.1 ether, 0.3 ether);
        vm.stopPrank();
    }

    // ------------------------------------------------------------ scoped keys

    function test_scoped_payKeyPaysAnAllowlistedRecipientWithinItsBudget() public {
        vm.prank(payKey);
        wallet.execute(bob, 0.5 ether);
        assertEq(bob.balance, 0.5 ether);
        assertEq(wallet.spentToday(), 0.5 ether);                 // the wallet-wide limits count it too
        (,,, uint128 perTx, uint128 daily, uint128 spent) = wallet.scopedKeys(payKey);
        assertEq(perTx, 0.5 ether);
        assertEq(daily, 1 ether);
        assertEq(spent, 0.5 ether);
    }

    function test_scoped_payKeyIsBoundByItsOwnBudget() public {
        vm.prank(payKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.PerTxLimitExceeded.selector, 0.6 ether, 0.5 ether));
        wallet.execute(bob, 0.6 ether);                           // the session would allow 2 ETH
        vm.startPrank(payKey);
        wallet.execute(bob, 0.5 ether);
        wallet.execute(bob, 0.5 ether);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 1.1 ether, 1 ether));
        wallet.execute(bob, 0.1 ether);
        vm.stopPrank();
    }

    function test_scoped_payKeyIsStillBoundByTheRecipientAllowlist() public {
        vm.prank(payKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.RecipientNotAllowed.selector, attacker));
        wallet.execute(attacker, 0.1 ether);
    }

    function test_scoped_aKeyCannotUseAnotherScope() public {
        vm.prank(payKey);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.depositToVault(1, "");
        vm.prank(vaultKey);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.execute(bob, 0.1 ether);
    }

    function test_scoped_vaultKeyDepositsWithinTheVaultAndItsOwnBudget() public {
        vm.startPrank(vaultKey);
        wallet.depositToVault(1, "");
        wallet.depositToVault(2, "");
        wallet.depositToVault(3, "");
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 0.4 ether, 0.3 ether));
        wallet.depositToVault(4, "");
        vm.stopPrank();
        assertEq(address(vault).balance, 0.3 ether);
    }

    function test_scoped_expiryAndPauseApply() public {
        vm.prank(guardian);
        wallet.pause();
        vm.prank(payKey);
        vm.expectRevert(PolicyWallet.WalletPaused.selector);
        wallet.execute(bob, 0.1 ether);
        vm.prank(owner);
        wallet.unpause();
        vm.warp(block.timestamp + 7 days);
        vm.prank(payKey);
        vm.expectRevert(PolicyWallet.SessionExpired.selector);
        wallet.execute(bob, 0.1 ether);
    }

    function test_scoped_revocationIsInstantForOwnerGuardianAndTheKey() public {
        vm.prank(guardian);
        wallet.revokeScopedKey(payKey);
        vm.prank(payKey);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.execute(bob, 0.1 ether);
        vm.prank(vaultKey);
        wallet.revokeScopedKey(vaultKey);
        (uint8 scopes,,,,,) = wallet.scopedKeys(vaultKey);
        assertEq(scopes, 0);
        vm.prank(attacker);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.revokeScopedKey(sessionKey);
    }

    function test_scoped_revokingTheSessionStopsScopedEthSpending() public {
        vm.prank(owner);
        wallet.revokeSession();                                  // the wallet-wide ETH limits are gone with it
        vm.prank(payKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.PerTxLimitExceeded.selector, 0.1 ether, 0));
        wallet.execute(bob, 0.1 ether);
    }

    function test_scoped_installingIsTimelockedAndChecked() public {
        vm.startPrank(owner);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.setScopedKey(owner, PAY, uint64(block.timestamp + 1 days), 1, 1);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.setScopedKey(sessionKey, PAY, uint64(block.timestamp + 1 days), 1, 1);
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        wallet.setScopedKey(attacker, 0, uint64(block.timestamp + 1 days), 1, 1);
        vm.expectRevert(PolicyWallet.BadSetup.selector);
        wallet.setScopedKey(attacker, 32, uint64(block.timestamp + 1 days), 1, 1);
        vm.expectRevert(PolicyWallet.NotAuthorized.selector);
        wallet.setSession(payKey, uint64(block.timestamp + 1 days), 1, 1);    // a scoped key is not the session
        wallet.setDelay(1 days);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setScopedKey(attacker, PAY, uint64(block.timestamp + 1 days), 1, 1);
        vm.stopPrank();
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setScopedKey(attacker, PAY, uint64(block.timestamp + 1 days), 1, 1);
    }

    function test_scoped_theSessionKeyStillHasEveryScope() public {
        vm.startPrank(sessionKey);
        wallet.execute(bob, 1 ether);
        wallet.depositToVault(1, "");
        vm.stopPrank();
        assertEq(bob.balance, 1 ether);
    }

    function testFuzz_scoped_neverExceedsItsBudgetOrTheSessionLimits(uint96 a, uint96 b, uint96 c) public {
        uint256[3] memory amounts = [uint256(a) % 1 ether, uint256(b) % 1 ether, uint256(c) % 1 ether];
        uint256 sent;
        for (uint256 i; i < 3; ++i) {
            if (amounts[i] == 0) continue;
            vm.prank(payKey);
            try wallet.execute(bob, amounts[i]) { sent += amounts[i]; } catch {}
        }
        assertLe(sent, 1 ether);
        assertEq(bob.balance, sent);
    }

    // ------------------------------------------------------------ rolling window

    function test_rolling_offByDefaultTheLimitResetsAtMidnight() public {
        vm.warp((block.timestamp / 1 days + 1) * 1 days - 1 hours);    // 23:00 UTC
        vm.startPrank(sessionKey);
        wallet.execute(bob, 2 ether);
        wallet.execute(bob, 2 ether);
        wallet.execute(bob, 1 ether);
        vm.warp(block.timestamp + 2 hours);                              // 01:00 the next day
        wallet.execute(bob, 2 ether);                                    // calendar day: allowed again
        vm.stopPrank();
    }

    function test_rolling_onTheLastTwentyFourHoursCount() public {
        vm.prank(owner);
        wallet.setRollingLimit(true);
        vm.warp((block.timestamp / 1 days + 1) * 1 days - 1 hours);
        vm.startPrank(sessionKey);
        wallet.execute(bob, 2 ether);
        wallet.execute(bob, 2 ether);
        wallet.execute(bob, 1 ether);
        vm.warp(block.timestamp + 2 hours);                              // past midnight, not past 24 h
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.DailyLimitExceeded.selector, 7 ether, 5 ether));
        wallet.execute(bob, 2 ether);
        assertEq(wallet.remainingToday(), 0);
        vm.warp(block.timestamp + 23 hours);                             // 25 h after: out of the window
        wallet.execute(bob, 2 ether);
        vm.stopPrank();
    }

    function test_rolling_switchingOnCountsTheLastDayAtOnce() public {
        vm.prank(sessionKey);
        wallet.execute(bob, 2 ether);
        vm.prank(owner);
        wallet.setRollingLimit(true);
        assertEq(wallet.remainingToday(), 3 ether);
    }

    function test_rolling_switchingOffIsTimelockedAndFreesNothing() public {
        vm.startPrank(owner);
        wallet.setRollingLimit(true);
        wallet.setDelay(1 days);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setRollingLimit(false);
        vm.stopPrank();
        vm.prank(sessionKey);
        wallet.execute(bob, 2 ether);
        vm.startPrank(owner);
        bytes memory off = abi.encodeCall(PolicyWallet.setRollingLimit, (false));
        uint256 id = wallet.queueCall(off, false);
        vm.warp(block.timestamp + 1 days);
        wallet.executeQueued(id, off);
        vm.stopPrank();
        assertEq(wallet.spentToday(), 2 ether);                          // the window's spending is carried over
        assertFalse(wallet.rollingLimit());
    }

    function test_rolling_anyoneElseCannotSwitch() public {
        vm.prank(sessionKey);
        vm.expectRevert(PolicyWallet.NotOwner.selector);
        wallet.setRollingLimit(true);
    }

    // ------------------------------------------------------------ aggregate ceiling

    function test_aggregate_capsSendsAndVaultNotesTogether() public {
        vm.prank(owner);
        wallet.setAggregateLimit(1 ether);
        vm.startPrank(sessionKey);
        wallet.execute(bob, 0.8 ether);
        wallet.depositToVault(1, "");                                    // 0.9 ETH in all
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.AggregateLimitExceeded.selector, 1.0 ether + 0.1 ether, 1 ether));
        wallet.execute(bob, 0.2 ether);
        wallet.depositToVault(2, "");                                    // exactly 1 ETH
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.AggregateLimitExceeded.selector, 1.1 ether, 1 ether));
        wallet.depositToVault(3, "");
        vm.stopPrank();
    }

    function test_aggregate_coversTheLastTwentyFourHours() public {
        vm.prank(owner);
        wallet.setAggregateLimit(1 ether);
        vm.warp((block.timestamp / 1 days + 1) * 1 days - 1 hours);
        vm.prank(sessionKey);
        wallet.execute(bob, 1 ether);
        vm.warp(block.timestamp + 2 hours);                              // a new UTC day, not 24 h later
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.AggregateLimitExceeded.selector, 1.1 ether, 1 ether));
        wallet.execute(bob, 0.1 ether);
    }

    function test_aggregate_spendingBeforeTheCeilingWasSetCounts() public {
        vm.prank(sessionKey);
        wallet.execute(bob, 0.9 ether);
        vm.prank(owner);
        wallet.setAggregateLimit(1 ether);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.AggregateLimitExceeded.selector, 1.1 ether, 1 ether));
        wallet.execute(bob, 0.2 ether);
    }

    function test_aggregate_loweringIsInstantRaisingAndRemovingAreTimelocked() public {
        vm.startPrank(owner);
        wallet.setAggregateLimit(2 ether);
        wallet.setDelay(1 days);
        wallet.setAggregateLimit(1 ether);                               // lower: instant
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setAggregateLimit(3 ether);
        vm.expectRevert(PolicyWallet.MustQueue.selector);
        wallet.setAggregateLimit(0);                                     // removing is raising
        vm.stopPrank();
        assertEq(wallet.aggregateDailyLimit(), 1 ether);
    }

    function test_aggregate_subscriptionsCount() public {
        vm.startPrank(owner);
        wallet.setAggregateLimit(1 ether);
        uint256 id = wallet.createMandate(bob, 1 ether, 1 hours, 2, uint64(block.timestamp + 1 days));
        vm.stopPrank();
        vm.prank(sessionKey);
        wallet.execute(bob, 0.5 ether);
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.AggregateLimitExceeded.selector, 1.5 ether, 1 ether));
        wallet.triggerMandate(id);
    }

    // ------------------------------------------------------------ a raised delay reaches queued calls

    function test_queue_aRaisedDelayAppliesToAPendingCall() public {
        bytes memory raise = abi.encodeCall(PolicyWallet.setLimits, (10 ether, 50 ether));
        vm.startPrank(owner);
        wallet.setDelay(1 hours);
        uint256 t0 = block.timestamp;
        uint256 id = wallet.queueCall(raise, false);
        assertEq(wallet.queuedAt(id), t0);
        wallet.setDelay(3 days);
        vm.warp(t0 + 2 hours);
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.NotReady.selector, uint64(t0 + 3 days)));
        wallet.executeQueued(id, raise);
        vm.warp(t0 + 3 days);
        wallet.executeQueued(id, raise);
        vm.stopPrank();
    }

    function test_queue_aLoweredDelayNeverShortensAPendingCall() public {
        bytes memory raise = abi.encodeCall(PolicyWallet.setLimits, (10 ether, 50 ether));
        vm.startPrank(owner);
        wallet.setDelay(2 days);
        uint256 t0 = block.timestamp;
        uint256 id = wallet.queueCall(raise, false);
        bytes memory shorter = abi.encodeCall(PolicyWallet.setDelay, (1 hours));
        uint256 id2 = wallet.queueCall(shorter, false);
        vm.warp(t0 + 2 days);
        wallet.executeQueued(id2, shorter);                              // delay is 1 h now
        vm.expectRevert(abi.encodeWithSelector(PolicyWallet.NotReady.selector, uint64(t0 + 2 days)));
        vm.warp(t0 + 2 days - 1);
        wallet.executeQueued(id, raise);
        vm.warp(t0 + 2 days);
        wallet.executeQueued(id, raise);                                 // its own eta still holds
        vm.stopPrank();
    }
}
