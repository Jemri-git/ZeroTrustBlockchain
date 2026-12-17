// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/// @title ReputationManager
/// @notice Réputation des participants, en points de base (0 à 10 000).
/// @dev Moyenne avec décroissance : R = λ·R_précédente + (1-λ)·résultat,
///      où résultat vaut 10 000 (positif) ou 0 (négatif). Version simplifiée
///      du modèle de réputation de BlockIntelChain (Tolah, 2026, éq. 4).
contract ReputationManager is AccessControl {
    bytes32 public constant UPDATER_ROLE = keccak256("UPDATER_ROLE");

    uint16 public constant MAX_SCORE = 10_000;
    uint16 public constant INITIAL_SCORE = 5_000;

    /// @notice Poids de l'historique λ, en points de base (8 000 = 0,8).
    uint16 public lambdaBps = 8_000;

    struct Record {
        uint16 score;
        bool initialized;
        uint32 positive;
        uint32 negative;
    }

    mapping(address => Record) private _records;

    event ReputationUpdated(address indexed account, uint16 oldScore, uint16 newScore, bool positive, string reason);
    event LambdaUpdated(uint16 lambdaBps);

    error InvalidLambda();

    constructor(address admin) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

    function setLambda(uint16 newLambdaBps) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newLambdaBps >= MAX_SCORE) revert InvalidLambda();
        lambdaBps = newLambdaBps;
        emit LambdaUpdated(newLambdaBps);
    }

    function recordOutcome(address account, bool positive, string calldata reason) external onlyRole(UPDATER_ROLE) {
        Record storage r = _records[account];
        uint16 old = r.initialized ? r.score : INITIAL_SCORE;
        uint256 target = positive ? MAX_SCORE : 0;
        uint16 updated = uint16((uint256(lambdaBps) * old + (MAX_SCORE - lambdaBps) * target) / MAX_SCORE);
        r.score = updated;
        r.initialized = true;
        if (positive) r.positive++;
        else r.negative++;
        emit ReputationUpdated(account, old, updated, positive, reason);
    }

    function reputationOf(address account) public view returns (uint16) {
        Record storage r = _records[account];
        return r.initialized ? r.score : INITIAL_SCORE;
    }

    function recordOf(address account) external view returns (uint16 score, uint32 positive, uint32 negative) {
        Record storage r = _records[account];
        return (reputationOf(account), r.positive, r.negative);
    }
}
