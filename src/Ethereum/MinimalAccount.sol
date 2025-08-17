// SPDX-License-Identifier: MIT
pragma solidity ^0.8.8;

import {IAccount} from "lib/account-abstraction/contracts/interfaces/IAccount.sol";
import {SIG_VALIDATION_SUCCESS, SIG_VALIDATION_FAILED} from "lib/account-abstraction/contracts/core/Helpers.sol";
import {PackedUserOperation} from "lib/account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "lib/account-abstraction/contracts/interfaces/IEntryPoint.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract MinimalAccount is IAccount, Ownable {
    error MinimalAccount__NotFromEntryPointContract();
    error MinimalAccount__NotFromEntryPointContractOrOwner();
    error MinimalAccount__CallFailed(bytes result);

    IEntryPoint private immutable i_entryPointAddress;

    modifier requireFromEntryPoint() {
        if (msg.sender != address(i_entryPointAddress)) {
            revert MinimalAccount__NotFromEntryPointContract();
        }
        _;
    }

    modifier requireFromEntryPointOrOwner() {
        if (msg.sender != address(i_entryPointAddress) && msg.sender != owner()) {
            revert MinimalAccount__NotFromEntryPointContractOrOwner();
        }
        _;
    }

    constructor(address entryPointAddress) Ownable(msg.sender) {
        i_entryPointAddress = IEntryPoint(entryPointAddress);
    }

    receive() external payable {}

    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        override
        requireFromEntryPoint
        returns (uint256 validationData)
    {
        validationData = _validateSignature(userOp, userOpHash);
        _payMissingAccountFund(missingAccountFunds);
    }

    function execute(address destination, uint256 value, bytes calldata functionData)
        external
        requireFromEntryPointOrOwner
    {
        (bool success, bytes memory result) = destination.call{value: value}(functionData);
        if (!success) {
            revert MinimalAccount__CallFailed(result);
        }
    }

    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        returns (uint256)
    {
        bytes32 ethSignedMessageHash = MessageHashUtils.toEthSignedMessageHash(userOpHash);
        address signer = ECDSA.recover(ethSignedMessageHash, userOp.signature);
        if (signer != owner()) {
            return SIG_VALIDATION_FAILED;
        }
        return SIG_VALIDATION_SUCCESS;
    }

    function _payMissingAccountFund(uint256 missingAccountFunds) internal {
        if (missingAccountFunds != 0) {
            (bool success,) = payable(msg.sender).call{value: missingAccountFunds, gas: type(uint256).max}("");
            (success);
        }
    }

    function getEntryPoint() public view returns (IEntryPoint) {
        return i_entryPointAddress;
    }
}
