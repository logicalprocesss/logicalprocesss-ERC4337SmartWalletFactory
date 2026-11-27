// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts/token/ERC721/utils/ERC721Holder.sol";
import "@openzeppelin/contracts/token/ERC1155/utils/ERC1155Holder.sol";

interface IEntryPointLite {
    function getNonce(address sender, uint192 key) external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function withdrawTo(address payable withdrawAddress, uint256 amount) external;
}

/**
 * @title SimpleAccount (v2)
 * @dev ERC-4337 smart wallet with:
 *   1. Backup people ("guardians") who can help you recover a lost key
 *   2. A daily ETH spending limit
 *   3. A trusted-address list that skips the limit
 *   4. Waiting periods ("timelocks") on risky changes, so a thief who steals
 *      your key can't instantly weaken the wallet's protections
 *
 * IMPORTANT: the daily limit only covers ETH, not tokens (USDC, etc.).
 */
contract SimpleAccount is Initializable, UUPSUpgradeable, ERC721Holder, ERC1155Holder {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    // v0.7 EntryPoint: 0x0000000071727De22E5E9d8BAf0edAc6f37da032
    address public immutable ENTRY_POINT;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    // ── Waiting periods ──
    uint256 public constant RECOVERY_DELAY = 2 days;
    uint256 public constant GUARDIAN_DELAY = 2 days;
    uint256 public constant UPGRADE_DELAY = 2 days;
    uint256 public constant LIMIT_DELAY = 1 days;
    uint256 public constant TRUSTED_DELAY = 1 days;
    uint256 public constant MAX_GUARDIANS = 10;

    address public owner;

    struct PackedUserOperation {
        address sender;
        uint256 nonce;
        bytes initCode;
        bytes callData;
        bytes32 accountGasLimits;
        uint256 preVerificationGas;
        bytes32 gasFees;
        bytes paymasterAndData;
        bytes signature;
    }

    // ── Guardians ──
    address[] internal _guardians;
    mapping(address => bool) public isGuardian;
    uint256 public threshold; // how many guardians must agree
    bytes32 public pendingGuardianHash;
    uint256 public pendingGuardianEta;

    // ── Recovery ──
    uint256 public recoveryId;
    address public recoveryNewOwner;
    uint256 public recoveryApprovals;
    uint256 public recoveryEta; // 0 = not yet approved by enough guardians
    mapping(uint256 => mapping(address => bool)) internal _recoveryApproved;

    // ── Spending limit ──
    uint256 public dailyLimit; // in wei; starts as "no limit"
    uint256 public spentInWindow;
    uint256 public windowStart;
    uint256 public pendingLimit;
    uint256 public pendingLimitEta;
    mapping(address => bool) public isTrusted;
    mapping(address => uint256) public trustedEta;

    // ── Upgrades ──
    address public pendingImplementation;
    uint256 public pendingImplementationEta;

    // ── Events ──
    event Executed(address indexed target, uint256 value, bytes data);
    event OwnerChanged(address indexed oldOwner, address indexed newOwner);
    event GuardiansUpdated(address[] guardians, uint256 threshold);
    event GuardianChangeQueued(uint256 eta);
    event RecoveryProposed(address indexed newOwner, address indexed guardian);
    event RecoveryApproved(address indexed guardian, uint256 approvals);
    event RecoveryCancelled();
    event DailyLimitChanged(uint256 newLimit);
    event DailyLimitIncreaseQueued(uint256 newLimit, uint256 eta);
    event TrustedQueued(address indexed account, uint256 eta);
    event TrustedChanged(address indexed account, bool trusted);
    event UpgradeQueued(address indexed implementation, uint256 eta);

    modifier onlyOwnerOrEntryPoint() {
        require(msg.sender == owner || msg.sender == ENTRY_POINT, "Not owner or EntryPoint");
        _;
    }

    modifier onlyGuardian() {
        require(isGuardian[msg.sender], "Not a guardian");
        _;
    }

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor(address entryPoint_) {
        require(entryPoint_ != address(0), "Zero address");
        ENTRY_POINT = entryPoint_;
        _disableInitializers();
    }

    function initialize(address _owner) external initializer {
        require(_owner != address(0), "Zero address");
        owner = _owner;
        dailyLimit = type(uint256).max; // no limit until you set one
    }

    receive() external payable {}

    // ═════════════════════ ERC-4337 validation ═════════════════════

    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external returns (uint256 validationData) {
        require(msg.sender == ENTRY_POINT, "Not EntryPoint");

        (address recovered, ECDSA.RecoverError err, ) =
            userOpHash.toEthSignedMessageHash().tryRecover(userOp.signature);
        validationData = (err == ECDSA.RecoverError.NoError && recovered == owner)
            ? 0
            : SIG_VALIDATION_FAILED;

        if (missingAccountFunds > 0) {
            (bool ok, ) = payable(msg.sender).call{value: missingAccountFunds}("");
            (ok);
        }
    }

    // ═════════════════════ Execution (with daily limit) ═════════════════════

    function execute(address target, uint256 value, bytes calldata data)
        external
        onlyOwnerOrEntryPoint
    {
        _checkSpend(target, value);
        (bool success, bytes memory result) = target.call{value: value}(data);
        if (!success) {
            assembly {
                revert(add(result, 32), mload(result))
            }
        }
        emit Executed(target, value, data);
    }

    function executeBatch(
        address[] calldata targets,
        uint256[] calldata values,
        bytes[] calldata data
    ) external onlyOwnerOrEntryPoint {
        require(
            targets.length == values.length && targets.length == data.length,
            "Length mismatch"
        );
        for (uint256 i = 0; i < targets.length; i++) {
            _checkSpend(targets[i], values[i]);
            (bool success, bytes memory result) = targets[i].call{value: values[i]}(data[i]);
            if (!success) {
                assembly {
                    revert(add(result, 32), mload(result))
                }
            }
            emit Executed(targets[i], values[i], data[i]);
        }
    }

    // ═════════════════════ Daily limit ═════════════════════

    /// Lowering the limit is instant. RAISING it waits LIMIT_DELAY.
    function setDailyLimit(uint256 newLimit) external onlyOwnerOrEntryPoint {
        if (newLimit <= dailyLimit) {
            dailyLimit = newLimit;
            pendingLimitEta = 0;
            emit DailyLimitChanged(newLimit);
        } else {
            pendingLimit = newLimit;
            pendingLimitEta = block.timestamp + LIMIT_DELAY;
            emit DailyLimitIncreaseQueued(newLimit, pendingLimitEta);
        }
    }

    function applyLimitIncrease() external onlyOwnerOrEntryPoint {
        require(pendingLimitEta != 0 && block.timestamp >= pendingLimitEta, "Not ready");
        dailyLimit = pendingLimit;
        pendingLimitEta = 0;
        emit DailyLimitChanged(dailyLimit);
    }

    function remainingToday() external view returns (uint256) {
        if (block.timestamp >= windowStart + 1 days) return dailyLimit;
        return spentInWindow >= dailyLimit ? 0 : dailyLimit - spentInWindow;
    }

    function _checkSpend(address target, uint256 value) internal {
        if (value == 0 || isTrusted[target]) return;
        if (block.timestamp >= windowStart + 1 days) {
            windowStart = block.timestamp;
            spentInWindow = 0;
        }
        require(spentInWindow + value <= dailyLimit, "Daily limit exceeded");
        spentInWindow += value;
    }

    // ═════════════════════ Trusted addresses ═════════════════════

    /// Adding a trusted address waits TRUSTED_DELAY. Removing is instant.
    function queueTrusted(address account) external onlyOwnerOrEntryPoint {
        require(account != address(0), "Zero address");
        trustedEta[account] = block.timestamp + TRUSTED_DELAY;
        emit TrustedQueued(account, trustedEta[account]);
    }

    function activateTrusted(address account) external onlyOwnerOrEntryPoint {
        require(trustedEta[account] != 0 && block.timestamp >= trustedEta[account], "Not ready");
        trustedEta[account] = 0;
        isTrusted[account] = true;
        emit TrustedChanged(account, true);
    }

    function removeTrusted(address account) external onlyOwnerOrEntryPoint {
        trustedEta[account] = 0;
        isTrusted[account] = false;
        emit TrustedChanged(account, false);
    }

    // ═════════════════════ Guardians ═════════════════════

    function guardians() external view returns (address[] memory) {
        return _guardians;
    }

    /// First setup is instant. Any later change waits GUARDIAN_DELAY.
    function setGuardians(address[] calldata list, uint256 newThreshold)
        external
        onlyOwnerOrEntryPoint
    {
        _validateGuardians(list, newThreshold);
        if (_guardians.length == 0) {
            _applyGuardians(list, newThreshold);
        } else {
            pendingGuardianHash = keccak256(abi.encode(list, newThreshold));
            pendingGuardianEta = block.timestamp + GUARDIAN_DELAY;
            emit GuardianChangeQueued(pendingGuardianEta);
        }
    }

    function applyGuardians(address[] calldata list, uint256 newThreshold)
        external
        onlyOwnerOrEntryPoint
    {
        require(pendingGuardianEta != 0, "Nothing queued");
        require(block.timestamp >= pendingGuardianEta, "Too early");
        require(
            keccak256(abi.encode(list, newThreshold)) == pendingGuardianHash,
            "Does not match queued change"
        );
        _validateGuardians(list, newThreshold);
        pendingGuardianEta = 0;
        pendingGuardianHash = 0;
        _applyGuardians(list, newThreshold);
    }

    function cancelGuardianChange() external onlyOwnerOrEntryPoint {
        pendingGuardianEta = 0;
        pendingGuardianHash = 0;
    }

    function _validateGuardians(address[] calldata list, uint256 t) internal view {
        require(list.length > 0 && list.length <= MAX_GUARDIANS, "Bad guardian count");
        require(t > 0 && t <= list.length, "Bad threshold");
        for (uint256 i = 0; i < list.length; i++) {
            require(list[i] != address(0) && list[i] != owner, "Bad guardian");
            for (uint256 j = 0; j < i; j++) {
                require(list[i] != list[j], "Duplicate guardian");
            }
        }
    }

    function _applyGuardians(address[] calldata list, uint256 t) internal {
        for (uint256 i = 0; i < _guardians.length; i++) {
            isGuardian[_guardians[i]] = false;
        }
        delete _guardians;
        for (uint256 i = 0; i < list.length; i++) {
            isGuardian[list[i]] = true;
            _guardians.push(list[i]);
        }
        threshold = t;
        _clearRecovery();
        emit GuardiansUpdated(list, t);
    }

    // ═════════════════════ Recovery ═════════════════════

    /// A guardian starts a recovery (called directly by the guardian).
    function proposeRecovery(address newOwner) external onlyGuardian {
        require(newOwner != address(0), "Zero address");
        require(recoveryNewOwner == address(0), "Recovery already active");
        recoveryId++;
        recoveryNewOwner = newOwner;
        recoveryApprovals = 0;
        recoveryEta = 0;
        emit RecoveryProposed(newOwner, msg.sender);
        _approveRecovery(msg.sender);
    }

    function approveRecovery() external onlyGuardian {
        require(recoveryNewOwner != address(0), "No recovery active");
        _approveRecovery(msg.sender);
    }

    function _approveRecovery(address guardian) internal {
        require(!_recoveryApproved[recoveryId][guardian], "Already approved");
        _recoveryApproved[recoveryId][guardian] = true;
        recoveryApprovals++;
        emit RecoveryApproved(guardian, recoveryApprovals);
        if (recoveryEta == 0 && recoveryApprovals >= threshold) {
            recoveryEta = block.timestamp + RECOVERY_DELAY;
        }
    }

    /// Anyone can finish a recovery once enough guardians agreed AND the wait is over.
    function executeRecovery() external {
        require(recoveryEta != 0 && block.timestamp >= recoveryEta, "Not ready");
        address oldOwner = owner;
        address newOwner = recoveryNewOwner;
        _clearRecovery();
        // Wipe anything queued under the old owner
        pendingGuardianEta = 0;
        pendingGuardianHash = 0;
        pendingLimitEta = 0;
        pendingImplementationEta = 0;
        pendingImplementation = address(0);
        owner = newOwner;
        emit OwnerChanged(oldOwner, newOwner);
    }

    /// The owner can stop a recovery (for example if guardians were tricked).
    function cancelRecovery() external onlyOwnerOrEntryPoint {
        _clearRecovery();
        emit RecoveryCancelled();
    }

    function _clearRecovery() internal {
        recoveryNewOwner = address(0);
        recoveryApprovals = 0;
        recoveryEta = 0;
    }

    // ═════════════════════ Owner ═════════════════════

    function changeOwner(address newOwner) external onlyOwnerOrEntryPoint {
        require(newOwner != address(0), "Zero address");
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }

    // ═════════════════════ Upgrades (with waiting period) ═════════════════════

    function queueUpgrade(address newImplementation) external onlyOwnerOrEntryPoint {
        require(newImplementation != address(0), "Zero address");
        pendingImplementation = newImplementation;
        pendingImplementationEta = block.timestamp + UPGRADE_DELAY;
        emit UpgradeQueued(newImplementation, pendingImplementationEta);
    }

    function cancelUpgrade() external onlyOwnerOrEntryPoint {
        pendingImplementation = address(0);
        pendingImplementationEta = 0;
    }

    function _authorizeUpgrade(address newImplementation) internal override onlyOwnerOrEntryPoint {
        require(
            pendingImplementation == newImplementation &&
                pendingImplementationEta != 0 &&
                block.timestamp >= pendingImplementationEta,
            "Upgrade not ready"
        );
        pendingImplementation = address(0);
        pendingImplementationEta = 0;
    }

    // ═════════════════════ EntryPoint helpers ═════════════════════

    function addDeposit() external payable {
        (bool ok, ) = ENTRY_POINT.call{value: msg.value}("");
        require(ok, "Deposit failed");
    }

    function getDeposit() external view returns (uint256) {
        return IEntryPointLite(ENTRY_POINT).balanceOf(address(this));
    }

    function withdrawDepositTo(address payable to, uint256 amount) external onlyOwnerOrEntryPoint {
        _checkSpend(to, amount);
        IEntryPointLite(ENTRY_POINT).withdrawTo(to, amount);
    }

    function getNonce() external view returns (uint256) {
        return IEntryPointLite(ENTRY_POINT).getNonce(address(this), 0);
    }
}
