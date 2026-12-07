// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";

/// Placeholder implementation that sets the proxy owner, so the official ValidationRegistry
/// (whose initialize is `reinitializer(2) onlyOwner`) can be installed with upgradeToAndCall.
/// Same role as MinimalUUPS in erc-8004-contracts, with the deployer as owner.
contract Bootstrap is OwnableUpgradeable, UUPSUpgradeable {
    address private _identityRegistry;

    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_) public initializer {
        __Ownable_init(owner_);
        __UUPSUpgradeable_init();
    }

    function _authorizeUpgrade(address) internal override onlyOwner {}
}
