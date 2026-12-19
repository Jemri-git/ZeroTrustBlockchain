// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/// @title CTIToken
/// @notice Jeton ERC-20 qui récompense les contributions validées et sert à payer
///         l'accès aux renseignements TLP:AMBER (inspiré du « CTI token » de Riesco et al., 2020).
contract CTIToken is ERC20, AccessControl {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");

    event RewardMinted(address indexed to, uint256 amount, uint256 indexed intelId, string reason);

    mapping(address => bool) public initialGranted;

    error AlreadyGranted();

    constructor(address admin) ERC20("CTI Token", "CTI") {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

    function mintReward(address to, uint256 amount, uint256 intelId, string calldata reason)
        external
        onlyRole(MINTER_ROLE)
    {
        _mint(to, amount);
        emit RewardMinted(to, amount, intelId, reason);
    }

    /// @notice Dotation initiale d'un membre par le coordinateur (démarrage du consortium).
    ///         Une seule fois par membre.
    function grantInitialBalance(address to, uint256 amount) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (initialGranted[to]) revert AlreadyGranted();
        initialGranted[to] = true;
        _mint(to, amount);
    }
}
