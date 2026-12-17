// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ParticipantRegistry} from "./ParticipantRegistry.sol";
import {CTIRegistry} from "./CTIRegistry.sol";

interface IReviewerLookup {
    function isReviewer(uint256 intelId, address account) external view returns (bool);
}

/// @title AccessManager
/// @notice Droits de lecture selon le niveau TLP et distribution des clés de déchiffrement.
/// @dev La clé AES d'un paquet est remise au destinataire sous forme d'« enveloppe » chiffrée
///      avec sa clé publique (ECIES). L'enveloppe est stockée ici : tout le monde peut la lire,
///      seul le destinataire peut l'ouvrir. TLP:CLEAR publie la clé en clair.
///
///      Règles d'accès :
///        CLEAR, GREEN : tout membre actif ayant le rôle consommateur, gratuitement ;
///        AMBER        : idem, contre paiement de `accessFee` CTI reversés au producteur ;
///        RED          : uniquement les comptes explicitement autorisés par le producteur.
///      Limite : une copie déjà déchiffrée ne peut pas être reprise après révocation.
contract AccessManager is AccessControl {
    using SafeERC20 for IERC20;

    ParticipantRegistry public immutable participants;
    CTIRegistry public immutable registry;
    IReviewerLookup public immutable validation;
    IERC20 public immutable token;

    uint256 public accessFee = 5 ether; // 5 CTI pour un renseignement AMBER

    mapping(uint256 => mapping(address => bool)) public granted;
    mapping(uint256 => mapping(address => bool)) public redAllowed;
    mapping(uint256 => mapping(address => bytes)) private _envelopes;
    mapping(uint256 => bytes) public clearKey;
    mapping(uint256 => uint256) public accessCount;

    event AccessRequested(uint256 indexed intelId, address indexed consumer, uint256 feePaid);
    event AccessGranted(uint256 indexed intelId, address indexed consumer);
    event RedAccessAllowed(uint256 indexed intelId, address indexed consumer);
    event KeyDelivered(uint256 indexed intelId, address indexed recipient);
    event ClearKeyPublished(uint256 indexed intelId);
    event AccessFeeUpdated(uint256 fee);

    error NotAuthorized();
    error NotAvailable();
    error AlreadyGranted();
    error NotEligible();
    error InvalidEnvelope();

    constructor(
        address admin,
        ParticipantRegistry participants_,
        CTIRegistry registry_,
        IReviewerLookup validation_,
        IERC20 token_
    ) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        participants = participants_;
        registry = registry_;
        validation = validation_;
        token = token_;
    }

    function setAccessFee(uint256 fee) external onlyRole(DEFAULT_ADMIN_ROLE) {
        accessFee = fee;
        emit AccessFeeUpdated(fee);
    }

    /// @notice Le producteur autorise un consommateur précis pour un renseignement TLP:RED.
    function allowRedAccess(uint256 intelId, address consumer) external {
        if (registry.producerOf(intelId) != msg.sender) revert NotAuthorized();
        redAllowed[intelId][consumer] = true;
        emit RedAccessAllowed(intelId, consumer);
    }

    /// @notice Un consommateur demande l'accès à un renseignement validé.
    function requestAccess(uint256 intelId) external {
        if (!participants.isActiveWithRole(msg.sender, participants.CONSUMER_ROLE())) revert NotAuthorized();
        if (registry.statusOf(intelId) != CTIRegistry.Status.Validated) revert NotAvailable();
        address producer = registry.producerOf(intelId);
        if (msg.sender == producer || granted[intelId][msg.sender]) revert AlreadyGranted();

        CTIRegistry.TLP tlp = registry.tlpOf(intelId);
        uint256 fee;
        if (tlp == CTIRegistry.TLP.RED) {
            if (!redAllowed[intelId][msg.sender]) revert NotEligible();
        } else if (tlp == CTIRegistry.TLP.AMBER) {
            fee = accessFee;
            if (fee > 0) token.safeTransferFrom(msg.sender, producer, fee);
        }

        granted[intelId][msg.sender] = true;
        accessCount[intelId]++;
        emit AccessRequested(intelId, msg.sender, fee);
        emit AccessGranted(intelId, msg.sender);
    }

    /// @notice L'agent du producteur dépose l'enveloppe de clé d'un destinataire autorisé
    ///         (consommateur ayant obtenu l'accès, ou relecteur désigné).
    function deliverKey(uint256 intelId, address recipient, bytes calldata envelope) external {
        if (registry.producerOf(intelId) != msg.sender) revert NotAuthorized();
        if (!granted[intelId][recipient] && !validation.isReviewer(intelId, recipient)) revert NotEligible();
        if (envelope.length == 0 || envelope.length > 512) revert InvalidEnvelope();
        _envelopes[intelId][recipient] = envelope;
        emit KeyDelivered(intelId, recipient);
    }

    /// @notice Publication de la clé en clair, réservée aux renseignements TLP:CLEAR validés.
    function publishClearKey(uint256 intelId, bytes calldata key) external {
        if (registry.producerOf(intelId) != msg.sender) revert NotAuthorized();
        if (registry.tlpOf(intelId) != CTIRegistry.TLP.CLEAR) revert NotEligible();
        if (registry.statusOf(intelId) != CTIRegistry.Status.Validated) revert NotAvailable();
        if (key.length != 32) revert InvalidEnvelope();
        clearKey[intelId] = key;
        emit ClearKeyPublished(intelId);
    }

    // ------------------------------------------------------------------ vues

    function hasAccess(uint256 intelId, address account) external view returns (bool) {
        return registry.producerOf(intelId) == account || granted[intelId][account]
            || validation.isReviewer(intelId, account);
    }

    function keyEnvelope(uint256 intelId, address recipient) external view returns (bytes memory) {
        return _envelopes[intelId][recipient];
    }
}
