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
///      Décision partagée : le coordinateur vérifie le dossier et donne son avis, puis les membres
///      votent. L'admission exige 2/3 des membres actifs, et non des votes exprimés.
///      Être membre ne donne aucun rôle de validateur QBFT : procédure de gouvernance distincte.
contract ParticipantRegistry is AccessControl {
    bytes32 public constant CONTRIBUTOR_ROLE = keccak256("CONTRIBUTOR_ROLE");
    bytes32 public constant REVIEWER_ROLE = keccak256("REVIEWER_ROLE");
    bytes32 public constant CONSUMER_ROLE = keccak256("CONSUMER_ROLE");

    uint256 public constant MAX_MEMBERS = 100;
    uint256 public constant MIN_VOTERS = 2; // jamais une décision à une seule voix

    /// @notice Nombre de membres fondateurs que le coordinateur peut admettre sans vote.
    uint256 public immutable founderLimit;
    /// @notice Durée d'un vote, en secondes ; fixée au déploiement.
    uint64 public immutable votePeriod;
    uint256 public founders;

    enum Status {
        None,
        Pending,
        Active,
        Suspended,
        Rejected,
        Voting
    }

    enum Kind {
        Admission,
        Suspension
    }

    /// @dev Vote en cours (ou dernier vote) concernant une organisation.
    struct Ballot {
        Kind kind;
        bool open;
        uint64 openedAt;
        uint64 deadline;
        uint32 eligible; // membres appelés à voter à l'ouverture
        uint32 required; // votes favorables nécessaires
        uint32 approvals;
        uint32 rejections;
        uint32 round; // distingue les votes successifs sur une même organisation
        bool contributor; // rôles accordés en cas d'admission
        bool reviewer;
        bool consumer;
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
    mapping(address => Ballot) private _ballots;
    mapping(address => mapping(uint32 => mapping(address => uint8))) private _votes; // 1 pour, 2 contre

    event MembershipRequested(address indexed account, bytes32 indexed orgId, bytes32 dossierHash);
    event MemberApproved(address indexed account, bytes32 indexed orgId, bool contributor, bool reviewer, bool consumer);
    event MembershipRejected(address indexed account, bytes32 indexed orgId, bytes32 justificationHash);
    event MemberSuspended(address indexed account, bytes32 indexed orgId, bytes32 justificationHash);
    event MemberReactivated(address indexed account, bytes32 indexed orgId, bytes32 justificationHash);
    event EncryptionKeyUpdated(address indexed account);
    event MemberVoteOpened(
        address indexed account, Kind kind, uint64 deadline, uint32 eligible, uint32 required, bytes32 justificationHash
    );
    event MemberVoteCast(address indexed account, address indexed voter, bool support);
    event MemberVoteClosed(address indexed account, Kind kind, bool passed, uint32 approvals, uint32 rejections);

    error AlreadyRegistered();
    error NotPending();
    error NotActive();
    error NotSuspended();
    error TooManyMembers();
    error InvalidKey();
    error InvalidRequest();
    error OrgIdTaken();
    error VoteRequired();
    error NotEnoughVoters();
    error VoteNotOpen();
    error VoteStillOpen();
    error NotEligible();
    error AlreadyVoted();

    constructor(address admin, uint256 founderLimit_, uint64 votePeriod_) {
        if (votePeriod_ == 0) revert InvalidRequest();
        founderLimit = founderLimit_;
        votePeriod = votePeriod_;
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

    /// @notice Démarrage du consortium : le coordinateur admet seul les membres fondateurs, car il
    ///         n'y a pas encore assez de votants. Le nombre de fondateurs est fixé au déploiement et
    ///         n'est jamais remis à zéro ; ensuite, seul un vote des membres peut admettre.
    function approve(address account, bool contributor, bool reviewer, bool consumer)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (_participants[account].status != Status.Pending) revert NotPending();
        if (founders >= founderLimit) revert VoteRequired();
        ++founders;
        _activate(account, contributor, reviewer, consumer);
    }

    /// @notice Le coordinateur a vérifié le dossier et donne un avis favorable : les membres votent.
    function openAdmissionVote(
        address account,
        bool contributor,
        bool reviewer,
        bool consumer,
        bytes32 justificationHash
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        Participant storage p = _participants[account];
        if (p.status != Status.Pending) revert NotPending();
        uint256 n = electorate();
        if (n < MIN_VOTERS) revert NotEnoughVoters();
        p.status = Status.Voting;
        Ballot storage b = _openBallot(account, Kind.Admission, n, justificationHash);
        b.contributor = contributor;
        b.reviewer = reviewer;
        b.consumer = consumer;
    }

    /// @notice Avis défavorable du coordinateur : la demande est refusée sans vote ; la
    ///         justification reste hors chaîne.
    function reject(address account, bytes32 justificationHash) external onlyRole(DEFAULT_ADMIN_ROLE) {
        Participant storage p = _participants[account];
        if (p.status != Status.Pending) revert NotPending();
        p.status = Status.Rejected;
        emit MembershipRejected(account, p.orgId, justificationHash);
    }

    /// @notice Suspension d'urgence, immédiate, que les autres membres doivent confirmer par un vote.
    ///         Sans confirmation à l'échéance, elle est levée. S'il n'y a pas assez de votants
    ///         (démarrage du consortium), la décision du coordinateur suffit.
    function suspend(address account, bytes32 justificationHash) external onlyRole(DEFAULT_ADMIN_ROLE) {
        Participant storage p = _participants[account];
        if (p.status != Status.Active) revert NotActive();
        p.status = Status.Suspended;
        emit MemberSuspended(account, p.orgId, justificationHash);
        uint256 n = electorate();
        if (n >= MIN_VOTERS) _openBallot(account, Kind.Suspension, n, justificationHash);
    }

    /// @notice Le coordinateur lève une suspension ; le vote éventuellement en cours est annulé.
    function reactivate(address account, bytes32 justificationHash) external onlyRole(DEFAULT_ADMIN_ROLE) {
        Participant storage p = _participants[account];
        if (p.status != Status.Suspended) revert NotSuspended();
        _ballots[account].open = false;
        p.status = Status.Active;
        emit MemberReactivated(account, p.orgId, justificationHash);
    }

    // ------------------------------------------------------------------ vote des membres

    /// @notice Vote d'un membre actif : admission (pour = admettre) ou suspension (pour = confirmer).
    ///         La décision s'applique dès qu'elle est acquise, sans attendre l'échéance.
    function voteOnMember(address account, bool support) external {
        Ballot storage b = _ballots[account];
        if (!b.open || block.timestamp > b.deadline) revert VoteNotOpen();
        // Un membre admis après l'ouverture n'a pas été compté parmi les votants
        if (!isActive(msg.sender) || _participants[msg.sender].joinedAt >= b.openedAt) revert NotEligible();
        if (_votes[account][b.round][msg.sender] != 0) revert AlreadyVoted();
        _votes[account][b.round][msg.sender] = support ? 1 : 2;
        if (support) ++b.approvals;
        else ++b.rejections;
        emit MemberVoteCast(account, msg.sender, support);
        if (b.approvals >= b.required) _settle(account, true);
        else if (b.rejections > b.eligible - b.required) _settle(account, false); // majorité hors d'atteinte
    }

    /// @notice Clôt un vote arrivé à échéance sans majorité. Ouvert à tous.
    function closeVote(address account) external {
        Ballot storage b = _ballots[account];
        if (!b.open) revert VoteNotOpen();
        if (block.timestamp <= b.deadline) revert VoteStillOpen();
        _settle(account, false);
    }

    function _openBallot(address account, Kind kind, uint256 n, bytes32 justificationHash)
        private
        returns (Ballot storage b)
    {
        b = _ballots[account];
        b.round++;
        b.kind = kind;
        b.open = true;
        b.openedAt = uint64(block.timestamp);
        b.deadline = uint64(block.timestamp) + votePeriod;
        b.eligible = uint32(n);
        uint256 required = (n * 2 + 2) / 3; // 2/3 arrondis au supérieur
        b.required = uint32(required < MIN_VOTERS ? MIN_VOTERS : required);
        b.approvals = 0;
        b.rejections = 0;
        emit MemberVoteOpened(account, kind, b.deadline, b.eligible, b.required, justificationHash);
    }

    function _settle(address account, bool passed) private {
        Ballot storage b = _ballots[account];
        Participant storage p = _participants[account];
        b.open = false;
        emit MemberVoteClosed(account, b.kind, passed, b.approvals, b.rejections);
        if (b.kind == Kind.Admission) {
            if (passed) {
                _activate(account, b.contributor, b.reviewer, b.consumer);
            } else {
                p.status = Status.Rejected;
                emit MembershipRejected(account, p.orgId, bytes32(0));
            }
        } else if (!passed) {
            p.status = Status.Active;
            emit MemberReactivated(account, p.orgId, bytes32(0));
        }
    }

    function _activate(address account, bool contributor, bool reviewer, bool consumer) private {
        Participant storage p = _participants[account];
        p.status = Status.Active;
        p.joinedAt = uint64(block.timestamp);
        if (contributor) _grantRole(CONTRIBUTOR_ROLE, account);
        if (reviewer) _grantRole(REVIEWER_ROLE, account);
        if (consumer) _grantRole(CONSUMER_ROLE, account);
        emit MemberApproved(account, p.orgId, contributor, reviewer, consumer);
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

    function getBallot(address account) external view returns (Ballot memory) {
        return _ballots[account];
    }

    /// @notice Vote d'un membre dans le dernier scrutin sur `account` : 0 aucun, 1 pour, 2 contre.
    function ballotVoteOf(address account, address voter) external view returns (uint8) {
        return _votes[account][_ballots[account].round][voter];
    }

    /// @notice Nombre de membres qui comptent dans la majorité des 2/3. Un membre dont la suspension
    ///         n'est pas encore confirmée reste compté : le coordinateur ne peut donc pas abaisser
    ///         le seuil d'un vote en suspendant des membres.
    function electorate() public view returns (uint256 n) {
        for (uint256 i; i < _members.length; ++i) {
            address a = _members[i];
            Status st = _participants[a].status;
            if (st == Status.Active || (st == Status.Suspended && _ballots[a].open)) ++n;
        }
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
