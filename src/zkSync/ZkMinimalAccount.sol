// SPDX-License-Identifier: MIT
pragma solidity ^0.8.8;

import {
    IAccount,
    ACCOUNT_VALIDATION_SUCCESS_MAGIC
} from "lib/foundry-era-contracts/src/system-contracts/contracts/interfaces/IAccount.sol";
import {
    Transaction,
    MemoryTransactionHelper
} from "lib/foundry-era-contracts/src/system-contracts/contracts/libraries/MemoryTransactionHelper.sol";
import {SystemContractsCaller} from
    "lib/foundry-era-contracts/src/system-contracts/contracts/libraries/SystemContractsCaller.sol";
import {
    NONCE_HOLDER_SYSTEM_CONTRACT,
    BOOTLOADER_FORMAL_ADDRESS,
    DEPLOYER_SYSTEM_CONTRACT
} from "lib/foundry-era-contracts/src/system-contracts/contracts/Constants.sol";
import {INonceHolder} from "lib/foundry-era-contracts/src/system-contracts/contracts/interfaces/INonceHolder.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Utils} from "lib/foundry-era-contracts/src/system-contracts/contracts/libraries/Utils.sol";

contract ZkMinimalAccount is IAccount, Ownable {
    using MemoryTransactionHelper for Transaction;

    /*  Errors   */
    error ZkMinimalAccount__NotEnoughBalance();
    error ZkMinimalAccount__OnlyBootLoaderAllowed();
    error ZkMinimalAccount__OnlyBootLoaderOrOwnerAllowed();
    error ZkMinimalAccount__ExecutionFailed();
    error ZkMinimalAccount__FailedToPay();
    error ZkMinimalAccount__InvalidSignature();

    /*  Modifiers   */
    modifier requireFromBootLoader() {
        if (msg.sender != BOOTLOADER_FORMAL_ADDRESS) {
            revert ZkMinimalAccount__OnlyBootLoaderAllowed();
        }
        _;
    }

    modifier requireFromBootLoaderOrOwner() {
        if (msg.sender != BOOTLOADER_FORMAL_ADDRESS && msg.sender != owner()) {
            revert ZkMinimalAccount__OnlyBootLoaderOrOwnerAllowed();
        }
        _;
    }

    /*  Constructor   */
    constructor() Ownable(msg.sender) {}

    /*  Receive   */
    receive() external payable {}

    /*//////////////////////////////*/
    /*      External Functions      */
    /*//////////////////////////////*/

    /**
     * @dev Validates a transaction before execution.
     *      This step ensures the transaction is well-formed,
     *      authorized by the account owner, and compliant with
     *      custom validation logic (e.g., signature checks, nonce, etc.).
     *
     * @notice _txHash The canonical hash of the transaction as computed by the bootloader.
     * @notice _suggestedSignedHash A hash suggested for signature verification (can differ from _txHash if custom schemes are used).
     * @param _transaction The full transaction data structure to be validated.
     *
     * @return magic A special return value indicating whether the transaction is valid or should be rejected.
     */
    function validateTransaction(bytes32, /*_txHash*/ bytes32, /*_suggestedSignedHash*/ Transaction memory _transaction)
        external
        payable
        override
        requireFromBootLoader
        returns (bytes4 magic)
    {
        return _validateTransaction(_transaction);
    }

    /**
     * @dev Executes a previously validated transaction.
     *      This is called by the bootloader to perform the actual
     *      state transition associated with the transaction
     *      (e.g., calling a contract, transferring tokens).
     *
     * @notice _txHash The canonical transaction hash.
     * @notice _suggestedSignedHash A signature verification hash provided for consistency.
     * @param _transaction The transaction details to execute.
     */
    function executeTransaction(bytes32, /*_txHash*/ bytes32, /*_suggestedSignedHash*/ Transaction memory _transaction)
        external
        payable
        override
        requireFromBootLoaderOrOwner
    {
        _executeTransaction(_transaction);
    }

    /**
     * @dev Executes a transaction directly when invoked externally,
     *      bypassing the bootloader’s internal dispatch flow.
     *      Used for special calls or meta-transactions that originate
     *      outside the bootloader context.
     *
     * @param _transaction The transaction data structure to execute.
     */
    function executeTransactionFromOutside(Transaction memory _transaction) external payable override {
        bytes4 magic = _validateTransaction(_transaction);
        if (magic != ACCOUNT_VALIDATION_SUCCESS_MAGIC) {
            revert ZkMinimalAccount__InvalidSignature();
        }
        _executeTransaction(_transaction);
    }

    /**
     * @dev Handles fee payment logic for a transaction.
     *      Ensures the bootloader or paymaster is compensated for gas usage,
     *      either from the account itself or through a delegated sponsor.
     *
     * @notice _txHash The canonical transaction hash.
     * @notice _suggestedSignedHash A helper hash that can be used for signature validation or off-chain references.
     * @param _transaction The transaction for which fees are being processed.
     */
    function payForTransaction(bytes32, /*_txHash*/ bytes32, /*_suggestedSignedHash*/ Transaction memory _transaction)
        external
        payable
        override
    {
        bool success = _transaction.payToTheBootloader();
        if (!success) {
            revert ZkMinimalAccount__FailedToPay();
        }
    }

    /**
     * @dev Prepares the transaction for interaction with a paymaster.
     *      This step is responsible for ensuring the paymaster can later
     *      sponsor or cover fees, and may involve custom approval logic.
     *
     * @param _txHash The canonical transaction hash.
     * @param _possibleSignedHash An alternative hash used when paymaster validation relies on different signing logic.
     * @param _transaction The transaction to be prepared for paymaster involvement.
     */
    function prepareForPaymaster(bytes32 _txHash, bytes32 _possibleSignedHash, Transaction memory _transaction)
        external
        payable
        override
    {}

    /*//////////////////////////////*/
    /*      Internal Functions      */
    /*//////////////////////////////*/

    function _validateTransaction(Transaction memory _transaction) internal returns (bytes4 magic) {
        //Call NonceHolder
        SystemContractsCaller.systemCallWithPropagatedRevert(
            uint32(gasleft()),
            address(NONCE_HOLDER_SYSTEM_CONTRACT),
            0,
            abi.encodeCall(INonceHolder.incrementMinNonceIfEquals, (_transaction.nonce))
        );

        //Check for fee to pay
        uint256 totalRequiredBalance = _transaction.totalRequiredBalance();
        if (totalRequiredBalance > address(this).balance) {
            revert ZkMinimalAccount__NotEnoughBalance();
        }

        //Check the signature
        bytes32 txHash = _transaction.encodeHash();
        address signer = ECDSA.recover(txHash, _transaction.signature);
        bool isValidSigner = signer == owner();
        if (isValidSigner) {
            magic = ACCOUNT_VALIDATION_SUCCESS_MAGIC;
        } else {
            magic = bytes4(0);
        }

        return magic;
    }

    function _executeTransaction(Transaction memory _transaction) internal {
        address to = address(uint160(_transaction.to));
        uint128 value = Utils.safeCastToU128(_transaction.value);
        bytes memory data = _transaction.data;

        if (to == address(DEPLOYER_SYSTEM_CONTRACT)) {
            uint32 gas = Utils.safeCastToU32(gasleft());
            SystemContractsCaller.systemCallWithPropagatedRevert(gas, to, value, data);
        } else {
            bool success;
            assembly {
                success := call(gas(), to, value, add(data, 0x20), mload(data), 0, 0)
            }
            if (!success) {
                revert ZkMinimalAccount__ExecutionFailed();
            }
        }
    }
}
