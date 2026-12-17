// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ParticipantRegistry} from "./ParticipantRegistry.sol";
import {CTIRegistry} from "./CTIRegistry.sol";
import {ReputationManager} from "./ReputationManager.sol";
import {CTIToken} from "./CTIToken.sol";

/// @title ValidationManager
/// @notice Relecture des renseignements par des pairs tirés au sort, pondérés par leur réputation.
/// @dev Le statut « validé » exprime l'avis des pairs : il ne prouve pas la malveillance réelle
///      d'un indicateur. Les relecteurs (analystes des organisations) sont distincts des
///      validateurs QBFT, qui confirment les blocs sans accéder au contenu.
///      Le tirage utilise un aléa dérivé du bloc précédent : il est influençable par un
///      validateur de blocs et n'est pas adapté à un environnement hostile (limite documentée).
contract ValidationManager is AccessControl {
    uint16 public constant BPS = 10_000;
    uint8 public constant MAX_REVIEWERS = 7;

    ParticipantRegistry public immutable participants;
    CTIRegistry public immutable registry;
    ReputationManager public immutable reputation;
    CTIToken public immutable token;

    // Paramètres réglables par le coordinateur
    uint8 public reviewersPerIntel = 3;
    // Quorum exprimé en fraction exacte : 2/3 des votes exprimés. (Une valeur en points de
    // base comme 6 667 rejetterait à tort un vote 2 pour / 1 contre.)
    uint8 public quorumNum = 2;
    uint8 public quorumDen = 3;
    uint64 public reviewWindow = 1 days;
    uint256 public baseReward = 100 ether; // 100 CTI (18 décimales)
    uint256 public reviewerReward = 10 ether;
    uint16 public weightQuality = 5_000;
    uint16 public weightFreshness = 2_500;
    uint16 public weightUniqueness = 2_500;

    struct Review {
        address producer;
        address[] reviewers;
        uint64 deadline;
        uint8 approvals;
        uint8 rejections;
        uint8 novelVotes; // approbations signalant une information nouvelle pour le relecteur
        bool finalized;
        bool approved;
        uint256 reward;
    }

    enum Vote {
        None,
        Approve,
        Reject
    }

    mapping(uint256 => Review) private _reviews;
    mapping(uint256 => mapping(address => Vote)) public voteOf;
    mapping(uint256 => mapping(address => bool)) public isReviewer;
    mapping(address => uint256[]) private _assignments;

    event ReviewOpened(uint256 indexed intelId, address indexed producer, address[] reviewers, uint64 deadline);
    event VoteCast(uint256 indexed intelId, address indexed reviewer, bool approve, bool novel);
    event ReviewFinalized(
        uint256 indexed intelId, bool approved, uint8 approvals, uint8 rejections, uint8 novelVotes, uint256 reward
    );
    event ParametersUpdated();

    error OnlyRegistry();
    error NoReviewers();
    error UnknownReview();
    error NotAssignedReviewer();
    error AlreadyVoted();
    error ReviewClosed();
    error ReviewStillOpen();
    error InvalidParameters();

    constructor(
        address admin,
        ParticipantRegistry participants_,
        CTIRegistry registry_,
        ReputationManager reputation_,
        CTIToken token_
    ) {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        participants = participants_;
        registry = registry_;
        reputation = reputation_;
        token = token_;
    }

    function setParameters(
        uint8 reviewersPerIntel_,
        uint8 quorumNum_,
        uint8 quorumDen_,
        uint64 reviewWindow_,
        uint256 baseReward_,
        uint256 reviewerReward_,
        uint16 wQuality,
        uint16 wFreshness,
        uint16 wUniqueness
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        if (
            reviewersPerIntel_ == 0 || reviewersPerIntel_ > MAX_REVIEWERS || quorumNum_ == 0 || quorumDen_ == 0 || quorumNum_ > quorumDen_
                || reviewWindow_ == 0 || uint256(wQuality) + wFreshness + wUniqueness != BPS
        ) revert InvalidParameters();
        reviewersPerIntel = reviewersPerIntel_;
        quorumNum = quorumNum_;
        quorumDen = quorumDen_;
        reviewWindow = reviewWindow_;
        baseReward = baseReward_;
        reviewerReward = reviewerReward_;
        weightQuality = wQuality;
        weightFreshness = wFreshness;
        weightUniqueness = wUniqueness;
        emit ParametersUpdated();
    }

    // ---------------------------------------------------------------- relecture

    /// @notice Appelée par le registre à chaque soumission : tire au sort les relecteurs.
    function openReview(uint256 intelId, address producer) external {
        if (msg.sender != address(registry)) revert OnlyRegistry();

        address[] memory candidates = participants.activeReviewers(producer);
        if (candidates.length == 0) revert NoReviewers();

        uint256 seed = uint256(keccak256(abi.encode(blockhash(block.number - 1), block.prevrandao, intelId, producer)));
        address[] memory chosen = _drawReviewers(candidates, seed);

        Review storage r = _reviews[intelId];
        r.producer = producer;
        r.deadline = uint64(block.timestamp) + reviewWindow;
        r.reviewers = chosen;
        for (uint256 i; i < chosen.length; ++i) {
            isReviewer[intelId][chosen[i]] = true;
            _assignments[chosen[i]].push(intelId);
        }
        emit ReviewOpened(intelId, producer, chosen, r.deadline);
    }

    /// @dev Tirage pondéré par la réputation (+1 pour qu'aucun poids ne soit nul), sans remise.
    function _drawReviewers(address[] memory candidates, uint256 seed) private view returns (address[] memory chosen) {
        uint256 n = candidates.length;
        uint256 k = reviewersPerIntel < n ? reviewersPerIntel : n;
        uint256[] memory weights = new uint256[](n);
        uint256 total;
        for (uint256 i; i < n; ++i) {
            weights[i] = uint256(reputation.reputationOf(candidates[i])) + 1;
            total += weights[i];
        }
        chosen = new address[](k);
        for (uint256 picked; picked < k; ++picked) {
            uint256 target = uint256(keccak256(abi.encode(seed, picked))) % total;
            uint256 acc;
            for (uint256 i; i < n; ++i) {
                if (weights[i] == 0) continue;
                acc += weights[i];
                if (target < acc) {
                    chosen[picked] = candidates[i];
                    total -= weights[i];
                    weights[i] = 0;
                    break;
                }
            }
        }
    }

    /// @param approve  le renseignement paraît correct et exploitable
    /// @param novel    l'information était inconnue du relecteur (mesure d'unicité)
    function vote(uint256 intelId, bool approve, bool novel) external {
        Review storage r = _existing(intelId);
        if (!isReviewer[intelId][msg.sender]) revert NotAssignedReviewer();
        if (r.finalized || block.timestamp > r.deadline) revert ReviewClosed();
        if (voteOf[intelId][msg.sender] != Vote.None) revert AlreadyVoted();

        if (approve) {
            voteOf[intelId][msg.sender] = Vote.Approve;
            r.approvals++;
            if (novel) r.novelVotes++;
        } else {
            voteOf[intelId][msg.sender] = Vote.Reject;
            r.rejections++;
        }
        emit VoteCast(intelId, msg.sender, approve, approve && novel);

        if (uint256(r.approvals) + r.rejections == r.reviewers.length) _finalize(intelId, r);
    }

    /// @notice Clôture après l'échéance (tout le monde peut l'appeler).
    function finalize(uint256 intelId) external {
        Review storage r = _existing(intelId);
        if (r.finalized) revert ReviewClosed();
        if (block.timestamp <= r.deadline) revert ReviewStillOpen();
        _finalize(intelId, r);
    }

    function _finalize(uint256 intelId, Review storage r) private {
        r.finalized = true;
        uint256 votes = uint256(r.approvals) + r.rejections;

        if (votes == 0) {
            // Personne n'a relu : rejet sans pénaliser le producteur.
            registry.setReviewOutcome(intelId, false);
            for (uint256 i; i < r.reviewers.length; ++i) {
                reputation.recordOutcome(r.reviewers[i], false, "review-missed");
            }
            emit ReviewFinalized(intelId, false, 0, 0, 0, 0);
            return;
        }

        bool approved = uint256(r.approvals) * quorumDen >= votes * quorumNum;
        r.approved = approved;
        registry.setReviewOutcome(intelId, approved);
        reputation.recordOutcome(r.producer, approved, approved ? "intel-validated" : "intel-rejected");

        for (uint256 i; i < r.reviewers.length; ++i) {
            address rev = r.reviewers[i];
            Vote v = voteOf[intelId][rev];
            if (v == Vote.None) {
                reputation.recordOutcome(rev, false, "review-missed");
            } else if ((v == Vote.Approve) == approved) {
                reputation.recordOutcome(rev, true, "review-aligned");
                if (reviewerReward > 0) token.mintReward(rev, reviewerReward, intelId, "review");
            } else {
                reputation.recordOutcome(rev, false, "review-dissent");
            }
        }

        if (approved) {
            uint256 reward = computeReward(intelId, r.approvals, r.novelVotes, votes);
            r.reward = reward;
            if (reward > 0) token.mintReward(r.producer, reward, intelId, "contribution");
        }
        emit ReviewFinalized(intelId, approved, r.approvals, r.rejections, r.novelVotes, r.reward);
    }

    /// @notice récompense = base × (wQ·qualité + wF·fraîcheur + wU·unicité), chaque facteur en points de base.
    function computeReward(uint256 intelId, uint8 approvals, uint8 novelVotes, uint256 votes)
        public
        view
        returns (uint256)
    {
        uint256 quality = uint256(approvals) * BPS / votes;
        uint256 uniqueness = approvals == 0 ? 0 : uint256(novelVotes) * BPS / approvals;
        (uint64 observedAt, uint64 submittedAt) = registry.timesOf(intelId);
        uint256 freshness = freshnessScore(submittedAt - observedAt);
        uint256 score = (weightQuality * quality + weightFreshness * freshness + weightUniqueness * uniqueness) / BPS;
        return baseReward * score / BPS;
    }

    /// @notice 100 % jusqu'à 1 jour d'ancienneté, puis décroissance linéaire jusqu'à 20 % à 30 jours.
    function freshnessScore(uint256 age) public pure returns (uint256) {
        if (age <= 1 days) return BPS;
        if (age >= 30 days) return 2_000;
        return BPS - (age - 1 days) * 8_000 / 29 days;
    }

    // ------------------------------------------------------------------ vues

    function getReview(uint256 intelId)
        external
        view
        returns (
            address producer,
            address[] memory reviewers,
            uint64 deadline,
            uint8 approvals,
            uint8 rejections,
            uint8 novelVotes,
            bool finalized,
            bool approved,
            uint256 reward
        )
    {
        Review storage r = _existing(intelId);
        return (
            r.producer, r.reviewers, r.deadline, r.approvals, r.rejections, r.novelVotes, r.finalized, r.approved, r.reward
        );
    }

    function assignmentsOf(address reviewer) external view returns (uint256[] memory) {
        return _assignments[reviewer];
    }

    function _existing(uint256 intelId) private view returns (Review storage r) {
        r = _reviews[intelId];
        if (r.producer == address(0)) revert UnknownReview();
    }
}
