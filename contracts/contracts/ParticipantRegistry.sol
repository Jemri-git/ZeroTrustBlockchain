// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/// @title ParticipantRegistry
/// @notice Adhésion des organisations au consortium et attribution de leurs rôles.
/// @dev Parcours du cahier des charges : demande, vérification par le coordinateur, admission,
///      configuration, test puis activation. L'identité légale, les contacts et les justificatifs
///      restent hors chaîne, dans le dossier d'adhésion détenu par le coordinateur : la chaîne ne
///      garde qu'un identifiant opaque, l'empreinte SHA-256 du dossier et la clé publique de
///      chiffrement (ECIES, secp256k1). Chaque décision du coordinateur est un événement public,
///      accompagné de l'empreinte de sa justification (conservée hors chaîne).
///      Être membre ne donne aucun rôle de validateur QBFT : procédure de gouvernance distincte.
contract ParticipantRegistry is AccessControl {
    bytes32 public constant CONTRIBUTOR_ROLE = keccak256("CONTRIBUTOR_ROLE");
    bytes32 public constant REVIEWER_ROLE = keccak256("REVIEWER_ROLE");
    bytes32 public constant CONSUMER_ROLE = keccak256("CONSUMER_ROLE");

    uint256 public constant MAX_MEMBERS = 100;

    enum Status {
        None,
        Pending,
        Active,
        Suspended,
        Rejected
    }

    struct Participant {
        bytes32 orgId; // identifiant opaque, sans lien lisible avec l'identité légale
        bytes32 dossierHash; // SHA-256 du dossier d'adhésion hors chaîne
        bytes encPubKey;
        Status status;
        uint64 requestedAt;
        uint64 joinedAt;
    }

    mapping(address => Participant) private _participants;
    mapping(bytes32 => address) public accountOfOrg;
    address[] private _members;

    event MembershipRequested(address indexed account, bytes32 indexed orgId, bytes32 dossierHash);
    event MemberApproved(address indexed account, bytes32 indexed orgId, bool contributor, bool reviewer, bool consumer);
    event MembershipRejected(address indexed account, bytes32 indexed orgId, bytes32 justificationHash);
    event MemberSuspended(address indexed account, bytes32 indexed orgId, bytes32 justificationHash);
    event MemberReactivated(address indexed account, bytes32 indexed orgId, bytes32 justificationHash);
    event EncryptionKeyUpdated(address indexed account);

    error AlreadyRegistered();
    error NotPending();
    error NotActive();
    error NotSuspended();
    error TooManyMembers();
    error InvalidKey();
    error InvalidRequest();
    error OrgIdTaken();

    constructor(address admin) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

    /// @notice Une organisation demande à rejoindre le consortium (étape 1). Le compte appelant
    ///         devient le compte de publication de l'organisation ; une demande refusée peut être
    ///         renouvelée avec un nouveau dossier.
    function requestMembership(bytes32 orgId, bytes32 dossierHash, bytes calldata encPubKey) external {
        Participant storage p = _participants[msg.sender];
        if (p.status != Status.None && p.status != Status.Rejected) revert AlreadyRegistered();
        if (orgId == bytes32(0) || dossierHash == bytes32(0)) revert InvalidRequest();
        address owner = accountOfOrg[orgId];
        if (owner != address(0) && owner != msg.sender) revert OrgIdTaken();
        _checkKey(encPubKey);
        if (p.status == Status.None) {
            if (_members.length >= MAX_MEMBERS) revert TooManyMembers();
            _members.push(msg.sender);
        } else if (p.orgId != orgId) {
            delete accountOfOrg[p.orgId];
        }
        accountOfOrg[orgId] = msg.sender;
        _participants[msg.sender] = Participant(orgId, dossierHash, encPubKey, Status.Pending, uint64(block.timestamp), 0);
        emit MembershipRequested(msg.sender, orgId, dossierHash);
    }

    /// @notice Le coordinateur admet l'organisation et attribue ses rôles (étapes 3 et 6).
    function approve(address account, bool contributor, bool reviewer, bool consumer)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        Participant storage p = _participants[account];
        if (p.status != Status.Pending) revert NotPending();
        p.status = Status.Active;
        p.joinedAt = uint64(block.timestamp);
        if (contributor) _grantRole(CONTRIBUTOR_ROLE, account);
        if (reviewer) _grantRole(REVIEWER_ROLE, account);
        if (consumer) _grantRole(CONSUMER_ROLE, account);
        emit MemberApproved(account, p.orgId, contributor, reviewer, consumer);
    }

    /// @notice Le coordinateur refuse une demande ; la justification reste hors chaîne.
    function reject(address account, bytes32 justificationHash) external onlyRole(DEFAULT_ADMIN_ROLE) {
        Participant storage p = _participants[account];
        if (p.status != Status.Pending) revert NotPending();
        p.status = Status.Rejected;
        emit MembershipRejected(account, p.orgId, justificationHash);
    }

    function suspend(address account, bytes32 justificationHash) external onlyRole(DEFAULT_ADMIN_ROLE) {
        Participant storage p = _participants[account];
        if (p.status != Status.Active) revert NotActive();
        p.status = Status.Suspended;
        emit MemberSuspended(account, p.orgId, justificationHash);
    }

    function reactivate(address account, bytes32 justificationHash) external onlyRole(DEFAULT_ADMIN_ROLE) {
        Participant storage p = _participants[account];
        if (p.status != Status.Suspended) revert NotSuspended();
        p.status = Status.Active;
        emit MemberReactivated(account, p.orgId, justificationHash);
    }

    /// @notice Rotation de la clé publique de chiffrement.
    function setEncryptionKey(bytes calldata encPubKey) external {
        Status st = _participants[msg.sender].status;
        if (st == Status.None || st == Status.Rejected) revert NotActive();
        _checkKey(encPubKey);
        _participants[msg.sender].encPubKey = encPubKey;
        emit EncryptionKeyUpdated(msg.sender);
    }

    // ------------------------------------------------------------------ vues

    function isActive(address account) public view returns (bool) {
        return _participants[account].status == Status.Active;
    }

    function isActiveWithRole(address account, bytes32 role) external view returns (bool) {
        return isActive(account) && hasRole(role, account);
    }

    function getParticipant(address account) external view returns (Participant memory) {
        return _participants[account];
    }

    function encryptionKeyOf(address account) external view returns (bytes memory) {
        return _participants[account].encPubKey;
    }

    function members() external view returns (address[] memory) {
        return _members;
    }

    /// @notice Relecteurs actifs, à l'exception d'un compte (le producteur).
    function activeReviewers(address exclude) external view returns (address[] memory out) {
        uint256 n = _members.length;
        address[] memory tmp = new address[](n);
        uint256 count;
        for (uint256 i; i < n; ++i) {
            address a = _members[i];
            if (a != exclude && isActive(a) && hasRole(REVIEWER_ROLE, a)) tmp[count++] = a;
        }
        out = new address[](count);
        for (uint256 i; i < count; ++i) out[i] = tmp[i];
    }

    /// @dev Clé publique secp256k1 non compressée (65 octets, préfixe 0x04).
    function _checkKey(bytes calldata key) private pure {
        if (key.length != 65 || key[0] != 0x04) revert InvalidKey();
    }
}
