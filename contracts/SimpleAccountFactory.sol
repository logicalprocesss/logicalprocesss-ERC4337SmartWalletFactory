// SPDX-License-Identifier: MIT
pragma solidity ^0.8.34;

import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import "./SimpleAccount.sol";

/**
 * @title SimpleAccountFactory
 * @dev Deploys SimpleAccount proxies using CREATE2 for deterministic addresses.
 *
 * Each (owner, salt) pair always maps to the same wallet address, so you can
 * receive funds at your wallet address before the wallet is actually deployed.
 *
 * Because the owner is baked into the wallet's creation data, nobody else can
 * deploy a wallet at your address with a different owner.
 */
contract SimpleAccountFactory {
    SimpleAccount public immutable accountImplementation;

    event AccountCreated(address indexed account, address indexed owner, uint256 salt);

    // CHANGED: the EntryPoint address is now passed in when you deploy the
    // factory, and handed on to SimpleAccount (which now requires it).
    // v0.7 EntryPoint: 0x0000000071727De22E5E9d8BAf0edAc6f37da032
    constructor(address entryPoint) {
        accountImplementation = new SimpleAccount(entryPoint);
    }

    /**
     * @dev Deploy a new wallet for the given owner and salt.
     * If one already exists at that address, return it instead.
     */
    function createAccount(address owner, uint256 salt) external returns (SimpleAccount) {
        address addr = getAddress(owner, salt);
        uint256 codeSize;
        assembly {
            codeSize := extcodesize(addr)
        }
        if (codeSize > 0) {
            return SimpleAccount(payable(addr));
        }

        bytes memory initData = abi.encodeCall(SimpleAccount.initialize, (owner));
        ERC1967Proxy proxy = new ERC1967Proxy{salt: bytes32(salt)}(
            address(accountImplementation),
            initData
        );
        emit AccountCreated(address(proxy), owner, salt);
        return SimpleAccount(payable(address(proxy)));
    }

    /**
     * @dev Predict the wallet address for an (owner, salt) pair.
     */
    function getAddress(address owner, uint256 salt) public view returns (address) {
        bytes memory initData = abi.encodeCall(SimpleAccount.initialize, (owner));
        bytes memory proxyBytecode = abi.encodePacked(
            type(ERC1967Proxy).creationCode,
            abi.encode(address(accountImplementation), initData)
        );
        bytes32 hash = keccak256(
            abi.encodePacked(
                bytes1(0xff),
                address(this),
                bytes32(salt),
                keccak256(proxyBytecode)
            )
        );
        return address(uint160(uint256(hash)));
    }
}
