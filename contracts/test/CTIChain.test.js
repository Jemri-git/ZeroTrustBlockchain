const { expect } = require("chai");
const { ethers } = require("hardhat");
const { loadFixture, time } = require("@nomicfoundation/hardhat-toolbox/network-helpers");
const { TLP, STATUS, DAY, fakeKey, orgRequest, deployAll, deployWithMembers, submit, reviewersOf } = require("./fixture");

const CTI = (n) => ethers.parseEther(String(n));

describe("ParticipantRegistry", () => {
  const J = ethers.id("justification hors chaîne");

  it("gère demande, approbation, suspension et réactivation", async () => {
    const { participants, admin, bank } = await loadFixture(deployAll);
    const [orgId, dossier, key] = orgRequest("b");
    await expect(participants.connect(bank).requestMembership(orgId, dossier, key))
      .to.emit(participants, "MembershipRequested").withArgs(bank.address, orgId, dossier);
    expect(await participants.isActive(bank.address)).to.equal(false);
    expect(await participants.accountOfOrg(orgId)).to.equal(bank.address);

    await expect(participants.connect(admin).approve(bank.address, true, false, true))
      .to.emit(participants, "MemberApproved").withArgs(bank.address, orgId, true, false, true);
    expect(await participants.isActive(bank.address)).to.equal(true);
    expect(await participants.hasRole(await participants.CONTRIBUTOR_ROLE(), bank.address)).to.equal(true);
    expect(await participants.hasRole(await participants.REVIEWER_ROLE(), bank.address)).to.equal(false);

    await expect(participants.suspend(bank.address, J))
      .to.emit(participants, "MemberSuspended").withArgs(bank.address, orgId, J);
    expect(await participants.isActive(bank.address)).to.equal(false);
    await participants.reactivate(bank.address, J);
    expect(await participants.isActive(bank.address)).to.equal(true);
  });

  it("ne publie sur la chaîne ni nom ni contact, seulement l'identifiant opaque et l'empreinte du dossier", async () => {
    const { participants, bank } = await loadFixture(deployAll);
    const [orgId, dossier, key] = orgRequest("b");
    await participants.connect(bank).requestMembership(orgId, dossier, key);
    const p = await participants.getParticipant(bank.address);
    expect(p.orgId).to.equal(orgId);
    expect(p.dossierHash).to.equal(dossier);
    expect(Object.keys(p.toObject())).to.have.members(["orgId", "dossierHash", "encPubKey", "status", "requestedAt", "joinedAt"]);
  });

  it("refuse une demande avec justification, puis accepte une nouvelle demande", async () => {
    const { participants, bank } = await loadFixture(deployAll);
    await participants.connect(bank).requestMembership(...orgRequest("b"));
    await expect(participants.reject(bank.address, J))
      .to.emit(participants, "MembershipRejected").withArgs(bank.address, orgRequest("b")[0], J);
    expect((await participants.getParticipant(bank.address)).status).to.equal(4); // Rejected
    await expect(participants.approve(bank.address, true, true, true))
      .to.be.revertedWithCustomError(participants, "NotPending");

    const [orgId2, dossier2, key2] = orgRequest("b-v2");
    await participants.connect(bank).requestMembership(orgId2, dossier2, key2);
    expect((await participants.getParticipant(bank.address)).status).to.equal(1); // Pending
    expect(await participants.accountOfOrg(orgRequest("b")[0])).to.equal(ethers.ZeroAddress);
    expect((await participants.members()).length).to.equal(1); // pas de doublon dans la liste
  });

  it("réserve approbation, refus et suspension au coordinateur", async () => {
    const { participants, bank, hospital } = await loadFixture(deployAll);
    await participants.connect(bank).requestMembership(...orgRequest("b"));
    for (const call of [
      participants.connect(hospital).approve(bank.address, true, true, true),
      participants.connect(hospital).reject(bank.address, J),
      participants.connect(hospital).suspend(bank.address, J),
    ]) await expect(call).to.be.revertedWithCustomError(participants, "AccessControlUnauthorizedAccount");
  });

  it("refuse une clé invalide, une demande incomplète, un identifiant déjà pris et les doubles inscriptions", async () => {
    const { participants, bank, hospital } = await loadFixture(deployAll);
    const [orgId, dossier, key] = orgRequest("b");
    await expect(participants.connect(bank).requestMembership(orgId, dossier, "0x1234"))
      .to.be.revertedWithCustomError(participants, "InvalidKey");
    await expect(participants.connect(bank).requestMembership(ethers.ZeroHash, dossier, key))
      .to.be.revertedWithCustomError(participants, "InvalidRequest");
    await participants.connect(bank).requestMembership(orgId, dossier, key);
    await expect(participants.connect(bank).requestMembership(orgId, dossier, key))
      .to.be.revertedWithCustomError(participants, "AlreadyRegistered");
    await expect(participants.connect(hospital).requestMembership(orgId, dossier, fakeKey("h")))
      .to.be.revertedWithCustomError(participants, "OrgIdTaken");
  });

  it("liste les relecteurs actifs en excluant le producteur et les suspendus", async () => {
    const ctx = await loadFixture(deployWithMembers);
    await ctx.participants.suspend(ctx.cert.address, ethers.ZeroHash);
    const list = await ctx.participants.activeReviewers(ctx.bank.address);
    expect([...list]).to.have.members([ctx.hospital.address, ctx.telecom.address, ctx.mallory.address]);
  });
});

describe("CTIRegistry", () => {
  it("refuse une soumission d'un compte non membre ou suspendu", async () => {
    const ctx = await loadFixture(deployWithMembers);
    await expect(submit(ctx, ctx.outsider)).to.be.revertedWithCustomError(ctx.registry, "NotAuthorized");
    await ctx.participants.suspend(ctx.bank.address, ethers.ZeroHash);
    await expect(submit(ctx, ctx.bank)).to.be.revertedWithCustomError(ctx.registry, "NotAuthorized");
  });

  it("enregistre les métadonnées et ouvre une relecture sans le producteur", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id, cipherHash } = await submit(ctx, ctx.bank, { tlp: TLP.AMBER });
    const intel = await ctx.registry.getIntel(id);
    expect(intel.producer).to.equal(ctx.bank.address);
    expect(intel.cipherHash).to.equal(cipherHash);
    expect(intel.tlp).to.equal(TLP.AMBER);
    expect(intel.status).to.equal(STATUS.PendingReview);

    const reviewers = (await ctx.validation.getReview(id)).reviewers;
    expect(reviewers.length).to.equal(3);
    expect(reviewers).to.not.include(ctx.bank.address);
    expect(new Set(reviewers).size).to.equal(3); // tirage sans remise
  });

  it("refuse un doublon tant que l'original est en relecture ou validé", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id, dedupKey } = await submit(ctx, ctx.bank);
    await expect(submit(ctx, ctx.hospital, { dedup: dedupKey }))
      .to.be.revertedWithCustomError(ctx.registry, "DuplicateIntel").withArgs(id);
  });

  it("autorise une republication après rejet", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id, dedupKey } = await submit(ctx, ctx.bank);
    for (const r of await reviewersOf(ctx, id)) await ctx.validation.connect(r).vote(id, false, false);
    expect(await ctx.registry.statusOf(id)).to.equal(STATUS.Rejected);
    await expect(submit(ctx, ctx.hospital, { dedup: dedupKey })).to.not.be.reverted;
  });

  it("refuse une date d'observation dans le futur", async () => {
    const ctx = await loadFixture(deployWithMembers);
    await expect(submit(ctx, ctx.bank, { ageSeconds: -3600 })).to.be.revertedWithCustomError(ctx.registry, "InvalidInput");
  });

  it("permet au seul producteur de retirer un renseignement", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.bank);
    await expect(ctx.registry.connect(ctx.hospital).revoke(id)).to.be.revertedWithCustomError(ctx.registry, "NotAuthorized");
    await expect(ctx.registry.connect(ctx.bank).revoke(id))
      .to.emit(ctx.registry, "IntelStatusChanged").withArgs(id, STATUS.Revoked);
  });

  it("n'accepte la décision de relecture que du gestionnaire de validation", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.bank);
    await expect(ctx.registry.connect(ctx.bank).setReviewOutcome(id, STATUS.Validated))
      .to.be.revertedWithCustomError(ctx.registry, "AccessControlUnauthorizedAccount");
  });
});

describe("ValidationManager", () => {
  it("valide au quorum, récompense le producteur et les relecteurs alignés", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.bank);
    const reviewers = await reviewersOf(ctx, id);
    for (const r of reviewers) await ctx.validation.connect(r).vote(id, true, true);

    expect(await ctx.registry.statusOf(id)).to.equal(STATUS.Validated);
    // qualité 100 %, fraîcheur 100 % (1 h), unicité 100 % -> 100 CTI
    expect(await ctx.token.balanceOf(ctx.bank.address)).to.equal(CTI(100));
    for (const r of reviewers) expect(await ctx.token.balanceOf(r.address)).to.equal(CTI(10));
    expect(await ctx.reputation.reputationOf(ctx.bank.address)).to.equal(6000); // 0,8×5000 + 0,2×10000
  });

  it("rejette sous le quorum et pénalise le producteur et le relecteur dissident", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.mallory);
    const [r1, r2, r3] = await reviewersOf(ctx, id);
    await ctx.validation.connect(r1).vote(id, false, false);
    await ctx.validation.connect(r2).vote(id, false, false);
    await ctx.validation.connect(r3).vote(id, true, false);

    expect(await ctx.registry.statusOf(id)).to.equal(STATUS.Rejected);
    expect(await ctx.token.balanceOf(ctx.mallory.address)).to.equal(0);
    expect(await ctx.reputation.reputationOf(ctx.mallory.address)).to.equal(4000);
    expect(await ctx.reputation.reputationOf(r3.address)).to.equal(4000);
    expect(await ctx.reputation.reputationOf(r1.address)).to.equal(6000);
  });

  it("valide à 2 voix pour et 1 contre (2/3 exact)", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.bank);
    const [r1, r2, r3] = await reviewersOf(ctx, id);
    await ctx.validation.connect(r1).vote(id, true, true);
    await ctx.validation.connect(r2).vote(id, true, true);
    await ctx.validation.connect(r3).vote(id, false, false);
    expect(await ctx.registry.statusOf(id)).to.equal(STATUS.Validated);
    expect(await ctx.reputation.reputationOf(r3.address)).to.equal(4000); // vote dissident
  });

  it("calcule la récompense selon qualité, fraîcheur et unicité", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.bank, { ageSeconds: 30 * DAY });
    const [r1, r2, r3] = await reviewersOf(ctx, id);
    await ctx.validation.connect(r1).vote(id, true, true);
    await ctx.validation.connect(r2).vote(id, true, false);
    await ctx.validation.connect(r3).vote(id, true, false);
    // qualité 10000, fraîcheur 2000, unicité 3333 -> (5000×10000 + 2500×2000 + 2500×3333)/10000 = 6333 bps
    expect(await ctx.token.balanceOf(ctx.bank.address)).to.equal(CTI(100) * 6333n / 10000n);
  });

  it("n'autorise que les relecteurs désignés, une seule fois, avant l'échéance", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.bank);
    const reviewers = await reviewersOf(ctx, id);
    const outsider = ctx.members.find((m) => m !== ctx.bank && !reviewers.includes(m));
    await expect(ctx.validation.connect(outsider).vote(id, true, true))
      .to.be.revertedWithCustomError(ctx.validation, "NotAssignedReviewer");
    await expect(ctx.validation.connect(ctx.bank).vote(id, true, true))
      .to.be.revertedWithCustomError(ctx.validation, "NotAssignedReviewer");
    await ctx.validation.connect(reviewers[0]).vote(id, true, true);
    await expect(ctx.validation.connect(reviewers[0]).vote(id, true, true))
      .to.be.revertedWithCustomError(ctx.validation, "AlreadyVoted");
    await time.increase(DAY + 1);
    await expect(ctx.validation.connect(reviewers[1]).vote(id, true, true))
      .to.be.revertedWithCustomError(ctx.validation, "ReviewClosed");
  });

  it("clôture après l'échéance et pénalise les relecteurs absents", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.bank);
    const [r1, r2, r3] = await reviewersOf(ctx, id);
    await ctx.validation.connect(r1).vote(id, true, true);
    await ctx.validation.connect(r2).vote(id, true, true);
    await expect(ctx.validation.finalize(id)).to.be.revertedWithCustomError(ctx.validation, "ReviewStillOpen");
    await time.increase(DAY + 1);
    await ctx.validation.finalize(id);
    expect(await ctx.registry.statusOf(id)).to.equal(STATUS.Validated);
    expect(await ctx.reputation.reputationOf(r3.address)).to.equal(4000);
  });

  it("déclare non concluante une relecture sans aucun vote, sans pénaliser le producteur", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.bank);
    await time.increase(DAY + 1);
    await expect(ctx.validation.finalize(id))
      .to.emit(ctx.validation, "ReviewFinalized").withArgs(id, STATUS.Inconclusive, 0, 0, 0, 0);
    expect(await ctx.registry.statusOf(id)).to.equal(STATUS.Inconclusive);
    expect(await ctx.reputation.reputationOf(ctx.bank.address)).to.equal(5000);
  });

  describe("quorum métier : 2 votes favorables sur 3 relecteurs désignés", () => {
    it("exige 2 votes favorables pour 3 relecteurs", async () => {
      const ctx = await loadFixture(deployWithMembers);
      expect(await ctx.validation.requiredApprovals(3)).to.equal(2);
      expect(await ctx.validation.requiredApprovals(2)).to.equal(2);
      expect(await ctx.validation.requiredApprovals(7)).to.equal(5);
    });

    it("un seul vote favorable ne valide jamais : relecture non concluante", async () => {
      const ctx = await loadFixture(deployWithMembers);
      const { id } = await submit(ctx, ctx.bank);
      const [r1, r2, r3] = await reviewersOf(ctx, id);
      await ctx.validation.connect(r1).vote(id, true, true);
      await time.increase(DAY + 1);
      await ctx.validation.finalize(id);

      expect(await ctx.registry.statusOf(id)).to.equal(STATUS.Inconclusive);
      expect((await ctx.validation.getReview(id)).approved).to.equal(false);
      // producteur ni récompensé ni pénalisé ; le votant n'est ni aligné ni dissident
      expect(await ctx.token.balanceOf(ctx.bank.address)).to.equal(0);
      expect(await ctx.reputation.reputationOf(ctx.bank.address)).to.equal(5000);
      expect(await ctx.reputation.reputationOf(r1.address)).to.equal(5000);
      expect(await ctx.token.balanceOf(r1.address)).to.equal(0);
      // les absents sont pénalisés
      expect(await ctx.reputation.reputationOf(r2.address)).to.equal(4000);
      expect(await ctx.reputation.reputationOf(r3.address)).to.equal(4000);
    });

    it("1 pour et 1 contre à l'échéance : non concluant", async () => {
      const ctx = await loadFixture(deployWithMembers);
      const { id } = await submit(ctx, ctx.bank);
      const [r1, r2] = await reviewersOf(ctx, id);
      await ctx.validation.connect(r1).vote(id, true, false);
      await ctx.validation.connect(r2).vote(id, false, false);
      await time.increase(DAY + 1);
      await ctx.validation.finalize(id);
      expect(await ctx.registry.statusOf(id)).to.equal(STATUS.Inconclusive);
    });

    it("2 contre et un absent à l'échéance : rejeté", async () => {
      const ctx = await loadFixture(deployWithMembers);
      const { id } = await submit(ctx, ctx.mallory);
      const [r1, r2, r3] = await reviewersOf(ctx, id);
      await ctx.validation.connect(r1).vote(id, false, false);
      await ctx.validation.connect(r2).vote(id, false, false);
      await time.increase(DAY + 1);
      await ctx.validation.finalize(id);
      expect(await ctx.registry.statusOf(id)).to.equal(STATUS.Rejected);
      expect(await ctx.reputation.reputationOf(ctx.mallory.address)).to.equal(4000);
      expect(await ctx.reputation.reputationOf(r3.address)).to.equal(4000);
    });

    it("un renseignement non concluant n'est pas accessible et peut être republié", async () => {
      const ctx = await loadFixture(deployWithMembers);
      const { id, dedupKey } = await submit(ctx, ctx.bank);
      await time.increase(DAY + 1);
      await ctx.validation.finalize(id);
      await expect(ctx.access.connect(ctx.hospital).requestAccess(id))
        .to.be.revertedWithCustomError(ctx.access, "NotAvailable");
      await expect(submit(ctx, ctx.hospital, { dedup: dedupKey })).to.not.be.reverted;
    });

    it("refuse de paramétrer moins de 2 relecteurs par renseignement", async () => {
      const ctx = await loadFixture(deployWithMembers);
      await expect(ctx.validation.setParameters(1, 2, 3, DAY, CTI(100), CTI(10), 5000, 2500, 2500))
        .to.be.revertedWithCustomError(ctx.validation, "InvalidParameters");
    });
  });

  it("refuse une soumission s'il y a moins de 2 relecteurs possibles", async () => {
    const ctx = await loadFixture(deployAll);
    await ctx.participants.connect(ctx.bank).requestMembership(...orgRequest("b"));
    await ctx.participants.approve(ctx.bank.address, true, false, true);
    ctx.members = [ctx.bank];
    await expect(submit(ctx, ctx.bank)).to.be.revertedWithCustomError(ctx.validation, "NoReviewers");
    // un seul relecteur possible : une validation à 2 votes serait impossible
    await ctx.participants.connect(ctx.hospital).requestMembership(...orgRequest("h"));
    await ctx.participants.approve(ctx.hospital.address, false, true, false);
    await expect(submit(ctx, ctx.bank)).to.be.revertedWithCustomError(ctx.validation, "NoReviewers");
  });

  it("n'ouvre une relecture que sur appel du registre", async () => {
    const ctx = await loadFixture(deployWithMembers);
    await expect(ctx.validation.openReview(99, ctx.bank.address))
      .to.be.revertedWithCustomError(ctx.validation, "OnlyRegistry");
  });

  it("valide les paramètres du coordinateur", async () => {
    const ctx = await loadFixture(deployWithMembers);
    await expect(ctx.validation.setParameters(3, 2, 3, DAY, CTI(100), CTI(10), 5000, 2500, 2000))
      .to.be.revertedWithCustomError(ctx.validation, "InvalidParameters");
    await expect(ctx.validation.connect(ctx.bank).setParameters(3, 2, 3, DAY, CTI(100), CTI(10), 5000, 2500, 2500))
      .to.be.revertedWithCustomError(ctx.validation, "AccessControlUnauthorizedAccount");
    await ctx.validation.setParameters(2, 1, 2, 600, CTI(50), 0, 6000, 2000, 2000);
    expect(await ctx.validation.reviewersPerIntel()).to.equal(2);
  });

  it("score de fraîcheur : 100 % à 1 jour, 20 % à 30 jours", async () => {
    const { validation } = await loadFixture(deployAll);
    expect(await validation.freshnessScore(0)).to.equal(10000);
    expect(await validation.freshnessScore(DAY)).to.equal(10000);
    expect(await validation.freshnessScore(15 * DAY + DAY / 2)).to.be.within(5900, 6100);
    expect(await validation.freshnessScore(30 * DAY)).to.equal(2000);
    expect(await validation.freshnessScore(400 * DAY)).to.equal(2000);
  });
});

describe("AccessManager", () => {
  async function validated(ctx, tlp) {
    const { id } = await submit(ctx, ctx.bank, { tlp });
    for (const r of await reviewersOf(ctx, id)) await ctx.validation.connect(r).vote(id, true, true);
    return id;
  }

  it("refuse l'accès à un renseignement non validé", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.bank);
    await expect(ctx.access.connect(ctx.hospital).requestAccess(id)).to.be.revertedWithCustomError(ctx.access, "NotAvailable");
  });

  it("TLP:GREEN : accès gratuit pour un membre consommateur, refusé à un tiers", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const id = await validated(ctx, TLP.GREEN);
    await expect(ctx.access.connect(ctx.hospital).requestAccess(id))
      .to.emit(ctx.access, "AccessGranted").withArgs(id, ctx.hospital.address);
    expect(await ctx.access.hasAccess(id, ctx.hospital.address)).to.equal(true);
    await expect(ctx.access.connect(ctx.outsider).requestAccess(id)).to.be.revertedWithCustomError(ctx.access, "NotAuthorized");
    await expect(ctx.access.connect(ctx.hospital).requestAccess(id)).to.be.revertedWithCustomError(ctx.access, "AlreadyGranted");
  });

  it("TLP:AMBER : le consommateur paie les frais au producteur", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const id = await validated(ctx, TLP.AMBER);
    await ctx.token.grantInitialBalance(ctx.hospital.address, CTI(20));
    await expect(ctx.access.connect(ctx.hospital).requestAccess(id)).to.be.reverted; // pas d'approbation ERC-20
    await ctx.token.connect(ctx.hospital).approve(await ctx.access.getAddress(), CTI(5));
    const before = await ctx.token.balanceOf(ctx.bank.address);
    const consumerBefore = await ctx.token.balanceOf(ctx.hospital.address);
    await ctx.access.connect(ctx.hospital).requestAccess(id);
    expect(await ctx.token.balanceOf(ctx.bank.address)).to.equal(before + CTI(5));
    expect(await ctx.token.balanceOf(ctx.hospital.address)).to.equal(consumerBefore - CTI(5));
  });

  it("TLP:RED : seul un consommateur autorisé par le producteur obtient l'accès", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const id = await validated(ctx, TLP.RED);
    await expect(ctx.access.connect(ctx.hospital).requestAccess(id)).to.be.revertedWithCustomError(ctx.access, "NotEligible");
    await expect(ctx.access.connect(ctx.telecom).allowRedAccess(id, ctx.hospital.address))
      .to.be.revertedWithCustomError(ctx.access, "NotAuthorized");
    await ctx.access.connect(ctx.bank).allowRedAccess(id, ctx.hospital.address);
    await expect(ctx.access.connect(ctx.hospital).requestAccess(id)).to.not.be.reverted;
  });

  it("le producteur remet une enveloppe de clé aux relecteurs et consommateurs autorisés uniquement", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const { id } = await submit(ctx, ctx.bank);
    const [r1] = await reviewersOf(ctx, id);
    const env = "0x" + "ab".repeat(113);
    await expect(ctx.access.connect(ctx.bank).deliverKey(id, r1.address, env))
      .to.emit(ctx.access, "KeyDelivered").withArgs(id, r1.address);
    expect(await ctx.access.keyEnvelope(id, r1.address)).to.equal(env);
    await expect(ctx.access.connect(ctx.bank).deliverKey(id, ctx.outsider.address, env))
      .to.be.revertedWithCustomError(ctx.access, "NotEligible");
    await expect(ctx.access.connect(ctx.hospital).deliverKey(id, r1.address, env))
      .to.be.revertedWithCustomError(ctx.access, "NotAuthorized");
  });

  it("la clé en clair n'est publiable que pour un renseignement TLP:CLEAR validé", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const key = "0x" + "11".repeat(32);
    const green = await validated(ctx, TLP.GREEN);
    await expect(ctx.access.connect(ctx.bank).publishClearKey(green, key)).to.be.revertedWithCustomError(ctx.access, "NotEligible");
    const clear = await validated(ctx, TLP.CLEAR);
    await ctx.access.connect(ctx.bank).publishClearKey(clear, key);
    expect(await ctx.access.clearKey(clear)).to.equal(key);
  });
});

describe("Scénario : acteur malveillant qui publie de faux indicateurs", () => {
  it("sa réputation chute et il pèse de moins en moins dans les tirages", async () => {
    const ctx = await loadFixture(deployWithMembers);
    const honest = [ctx.bank, ctx.hospital, ctx.telecom, ctx.cert];

    for (let round = 0; round < 5; round++) {
      const { id } = await submit(ctx, ctx.mallory);
      for (const r of await reviewersOf(ctx, id)) await ctx.validation.connect(r).vote(id, false, false);
      expect(await ctx.registry.statusOf(id)).to.equal(STATUS.Rejected);
    }
    const malloryRep = Number(await ctx.reputation.reputationOf(ctx.mallory.address));
    expect(malloryRep).to.be.below(2000); // 5000 × 0,8^5 ≈ 1638
    for (const h of honest) expect(Number(await ctx.reputation.reputationOf(h.address))).to.be.at.least(5000);
    expect(await ctx.token.balanceOf(ctx.mallory.address)).to.equal(0);
  });
});
