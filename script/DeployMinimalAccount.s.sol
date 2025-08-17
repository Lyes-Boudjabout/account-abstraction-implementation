// SPDX-License-Identifier: MIT
pragma solidity ^0.8.8;

import {Script} from "forge-std/Script.sol";
import {MinimalAccount} from "../src/Ethereum/MinimalAccount.sol";
import {HelperConfig, NetworkConfig} from "./HelperConfig.s.sol";

contract DeployMinimal is Script {
    function run() public returns (MinimalAccount, HelperConfig) {
        return deployMinimalAccount();
    }

    function deployMinimalAccount() public returns (MinimalAccount, HelperConfig) {
        HelperConfig helperConfig = new HelperConfig();
        NetworkConfig memory config = helperConfig.getConfig();

        vm.startBroadcast(config.account);
        MinimalAccount minimalAccount = new MinimalAccount(config.entryPoint);
        minimalAccount.transferOwnership(config.account);
        vm.stopBroadcast();

        return (minimalAccount, helperConfig);
    }
}
