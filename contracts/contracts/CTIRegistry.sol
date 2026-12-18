// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ParticipantRegistry} from "./ParticipantRegistry.sol";

interface IValidationManager {
    function openReview(uint256 intelId, address producer) external;
}

/// @title CTIRegistry
/// @notice Registre des renseignements partagés. Le contenu reste chiffré hors chaîne (IPFS) :
///         seules des métadonnées minimales et des empreintes sont inscrites ici.
contract CTIRegistry is AccessControl {
    bytes32 public constant VALIDATOR_CONTRACT_ROLE = keccak256("VALIDATOR_CONTRACT_ROLE");

    uint256 public constant MAX_CID_LENGTH = 128;
    uint256 public constant MAX_TYPE_LENGTH = 32;

    enum TLP {
        CLEAR,
        GREEN,
        AMBER,
        RED
    }

    enum Status {
        None,
        PendingReview,
        Validated,
        Rejected,
        Revoked,
        Inconclusive // relecture close sans quorum ni rejet : participation insuffisante
    }

    struct Intel {
        address producer;
        string cid; // adresse du paquet chiffré sur IPFS
        bytes32 cipherHash; // SHA-256 des octets exacts du paquet chiffré
        bytes32 dedupKey; // HMAC-SHA256(clé du consortium, IoC normalisés)
        TLP tlp;
        string intelType; // ex. "indicator", "malware", "attack-pattern"
        uint64 observedAt; // date d'observation déclarée par le producteur
        uint64 submittedAt;
        Status status;
    }

    ParticipantRegistry public immutable participants;
    IValidationManager public validationManager;

    Intel[] private _intel; // index 0 réservé (identifiants à partir de 1)
    mapping(bytes32 => uint256) public intelByDedupKey;
    mapping(address => uint256[]) private _byProducer;

    event IntelSubmitted(
        uint256 indexed intelId, address indexed producer, string cid, bytes32 cipherHash, TLP tlp, string intelType
    );
    event IntelStatusChanged(uint256 indexed intelId, Status status);
    event ValidationManagerSet(address validationManager);

    error NotAuthorized();
    error DuplicateIntel(uint256 existingId);
    error InvalidInput();
    error UnknownIntel();
    error InvalidTransition();
    error AlreadySet();

    constructor(address admin, ParticipantRegistry participants_) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        participants = participants_;
        _intel.push(); // identifiant 0 inutilisé
    }

    /// @notice Lien vers le gestionnaire de validation (une seule fois, au déploiement).
    function setValidationManager(IValidationManager vm) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (address(validationManager) != address(0)) revert AlreadySet();
        validationManager = vm;
        _grantRole(VALIDATOR_CONTRACT_ROLE, address(vm));
        emit ValidationManagerSet(address(vm));
    }

    /// @notice Publie un renseignement et ouvre sa relecture par les pairs.
    function submitIntel(
        string calldata cid,
        bytes32 cipherHash,
        bytes32 dedupKey,
        TLP tlp,
        string calldata intelType,
        uint64 observedAt
    ) external returns (uint256 intelId) {
        if (!participants.isActiveWithRole(msg.sender, participants.CONTRIBUTOR_ROLE())) revert NotAuthorized();
        if (
            bytes(cid).length == 0 || bytes(cid).length > MAX_CID_LENGTH || cipherHash == bytes32(0)
                || dedupKey == bytes32(0) || bytes(intelType).length == 0 || bytes(intelType).length > MAX_TYPE_LENGTH
                || observedAt > block.timestamp
        ) revert InvalidInput();

        uint256 existing = intelByDedupKey[dedupKey];
        if (existing != 0) {
            Status s = _intel[existing].status;
            // Un doublon d'un renseignement rejeté ou retiré peut être republié.
            if (s == Status.PendingReview || s == Status.Validated) revert DuplicateIntel(existing);
        }

        intelId = _intel.length;
        _intel.push(
            Intel({
                producer: msg.sender,
                cid: cid,
                cipherHash: cipherHash,
                dedupKey: dedupKey,
                tlp: tlp,
                intelType: intelType,
                observedAt: observedAt,
                submittedAt: uint64(block.timestamp),
                status: Status.PendingReview
            })
        );
        intelByDedupKey[dedupKey] = intelId;
        _byProducer[msg.sender].push(intelId);

        emit IntelSubmitted(intelId, msg.sender, cid, cipherHash, tlp, intelType);
        emit IntelStatusChanged(intelId, Status.PendingReview);

        validationManager.openReview(intelId, msg.sender);
    }

    /// @notice Décision de relecture, appelée uniquement par le gestionnaire de validation.
    function setReviewOutcome(uint256 intelId, Status outcome) external onlyRole(VALIDATOR_CONTRACT_ROLE) {
        Intel storage it = _get(intelId);
        if (it.status != Status.PendingReview) revert InvalidTransition();
        if (outcome != Status.Validated && outcome != Status.Rejected && outcome != Status.Inconclusive) {
            revert InvalidTransition();
        }
        it.status = outcome;
        emit IntelStatusChanged(intelId, it.status);
    }

    /// @notice Le producteur retire son renseignement. L'historique reste consultable.
    function revoke(uint256 intelId) external {
        Intel storage it = _get(intelId);
        if (it.producer != msg.sender) revert NotAuthorized();
        if (it.status == Status.Revoked) revert InvalidTransition();
        it.status = Status.Revoked;
        emit IntelStatusChanged(intelId, Status.Revoked);
    }

    // ------------------------------------------------------------------ vues

    function getIntel(uint256 intelId) external view returns (Intel memory) {
        return _get(intelId);
    }

    function intelCount() external view returns (uint256) {
        return _intel.length - 1;
    }

    function intelOf(address producer) external view returns (uint256[] memory) {
        return _byProducer[producer];
    }

    function producerOf(uint256 intelId) external view returns (address) {
        return _get(intelId).producer;
    }

    function statusOf(uint256 intelId) external view returns (Status) {
        return _get(intelId).status;
    }

    function tlpOf(uint256 intelId) external view returns (TLP) {
        return _get(intelId).tlp;
    }

    function timesOf(uint256 intelId) external view returns (uint64 observedAt, uint64 submittedAt) {
        Intel storage it = _get(intelId);
        return (it.observedAt, it.submittedAt);
    }

    function _get(uint256 intelId) private view returns (Intel storage) {
        if (intelId == 0 || intelId >= _intel.length) revert UnknownIntel();
        return _intel[intelId];
    }
}
