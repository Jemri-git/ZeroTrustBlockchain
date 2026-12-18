const { expect } = require("chai");
const { ethers } = require("hardhat");
const { loadFixture, time } = require("@nomicfoundation/hardhat-toolbox/network-helpers");
const { DAY, orgRequest, deployAll, deployWithMembers } = require("./fixture");

const J = ethers.id("dossier vérifié");
const S = { Pending: 1n, Active: 2n, Suspended: 3n, Rejected: 4n, Voting: 5n };

/// 5 membres fondateurs admis, puis une candidate : le vote devient obligatoire.
async function withCandidate() {
  const ctx = await deployWithMembers({ founders: 5 });
  ctx.p = ctx.participants;
  ctx.candidate = ctx.outsider;
  await ctx.p.connect(ctx.candidate).requestMembership(...orgRequest("candidate"));
  ctx.status = async (s) => (await ctx.p.getParticipant(s.address)).status;
  ctx.open = () => ctx.p.openAdmissionVote(ctx.candidate.address, true, true, false, J);
  ctx.vote = (who, yes, about = ctx.candidate) => ctx.p.connect(who).voteOnMember(about.address, yes);
  return ctx;
}

describe("Vote des membres sur les adhésions", () => {
  it("le coordinateur ne peut plus admettre seul une fois les fondateurs admis", async () => {
    const ctx = await loadFixture(withCandidate);
    await expect(ctx.p.approve(ctx.candidate.address, true, true, true)).to.be.revertedWithCustomError(ctx.p, "VoteRequired");
    // une suspension ne rend pas de place de fondateur
    await ctx.p.suspend(ctx.mallory.address, J);
    await expect(ctx.p.approve(ctx.candidate.address, true, true, true)).to.be.revertedWithCustomError(ctx.p, "VoteRequired");
  });

  it("admet dès 2/3 des membres actifs (4 sur 5), avec les rôles proposés", async () => {
    const ctx = await loadFixture(withCandidate);
    await expect(ctx.open()).to.emit(ctx.p, "MemberVoteOpened");
    expect(await ctx.status(ctx.candidate)).to.equal(S.Voting);
    const b = await ctx.p.getBallot(ctx.candidate.address);
    expect([b.eligible, b.required]).to.deep.equal([5n, 4n]);

    for (const m of [ctx.bank, ctx.hospital, ctx.telecom]) await ctx.vote(m, true);
    expect(await ctx.status(ctx.candidate)).to.equal(S.Voting); // 3 sur 5 ne suffit pas
    await expect(ctx.vote(ctx.cert, true))
      .to.emit(ctx.p, "MemberVoteClosed").withArgs(ctx.candidate.address, 0, true, 4, 0)
      .and.to.emit(ctx.p, "MemberApproved");
    expect(await ctx.status(ctx.candidate)).to.equal(S.Active);
    expect(await ctx.p.hasRole(await ctx.p.REVIEWER_ROLE(), ctx.candidate.address)).to.equal(true);
    expect(await ctx.p.hasRole(await ctx.p.CONSUMER_ROLE(), ctx.candidate.address)).to.equal(false);
    await expect(ctx.vote(ctx.mallory, false)).to.be.revertedWithCustomError(ctx.p, "VoteNotOpen");
  });

  it("refuse dès que la majorité est hors d'atteinte, et permet une nouvelle demande avec un vote neuf", async () => {
    const ctx = await loadFixture(withCandidate);
    await ctx.open();
    await ctx.vote(ctx.bank, true);
    await ctx.vote(ctx.hospital, false);
    expect(await ctx.status(ctx.candidate)).to.equal(S.Voting);
    await ctx.vote(ctx.telecom, false); // au mieux 3 pour sur 4 requis
    expect(await ctx.status(ctx.candidate)).to.equal(S.Rejected);

    await ctx.p.connect(ctx.candidate).requestMembership(...orgRequest("candidate-2"));
    await ctx.open();
    expect(await ctx.p.ballotVoteOf(ctx.candidate.address, ctx.bank.address)).to.equal(0n);
    for (const m of [ctx.bank, ctx.hospital, ctx.telecom, ctx.cert]) await ctx.vote(m, true);
    expect(await ctx.status(ctx.candidate)).to.equal(S.Active);
  });

  it("à l'échéance, une participation insuffisante vaut refus", async () => {
    const ctx = await loadFixture(withCandidate);
    await ctx.open();
    for (const m of [ctx.bank, ctx.hospital, ctx.telecom]) await ctx.vote(m, true);
    await expect(ctx.p.closeVote(ctx.candidate.address)).to.be.revertedWithCustomError(ctx.p, "VoteStillOpen");
    await time.increase(7 * DAY + 1);
    await expect(ctx.vote(ctx.cert, true)).to.be.revertedWithCustomError(ctx.p, "VoteNotOpen");
    await ctx.p.connect(ctx.candidate).closeVote(ctx.candidate.address);
    expect(await ctx.status(ctx.candidate)).to.equal(S.Rejected);
    await expect(ctx.p.closeVote(ctx.candidate.address)).to.be.revertedWithCustomError(ctx.p, "VoteNotOpen");
  });

  it("réserve le vote aux membres actifs comptés à l'ouverture, une seule fois chacun", async () => {
    const ctx = await loadFixture(withCandidate);
    const late = (await ethers.getSigners())[7];
    await ctx.p.connect(late).requestMembership(...orgRequest("late"));
    await ctx.p.openAdmissionVote(late.address, true, true, true, J);
    for (const m of [ctx.bank, ctx.hospital, ctx.telecom]) await ctx.vote(m, true, late);
    await ctx.open();
    await ctx.vote(ctx.cert, true, late); // « late » est admis après l'ouverture du second vote
    await expect(ctx.vote(late, true)).to.be.revertedWithCustomError(ctx.p, "NotEligible");
    await expect(ctx.vote(ctx.candidate, true)).to.be.revertedWithCustomError(ctx.p, "NotEligible");
    await expect(ctx.vote(ctx.admin, true)).to.be.revertedWithCustomError(ctx.p, "NotEligible"); // le coordinateur ne vote pas
    await ctx.vote(ctx.bank, true);
    await expect(ctx.vote(ctx.bank, true)).to.be.revertedWithCustomError(ctx.p, "AlreadyVoted");
  });

  it("une candidate en cours de vote n'a aucun droit et ne peut pas redéposer", async () => {
    const ctx = await loadFixture(withCandidate);
    await ctx.open();
    expect(await ctx.p.isActive(ctx.candidate.address)).to.equal(false);
    await expect(ctx.p.connect(ctx.candidate).requestMembership(...orgRequest("autre")))
      .to.be.revertedWithCustomError(ctx.p, "AlreadyRegistered");
    await expect(ctx.open()).to.be.revertedWithCustomError(ctx.p, "NotPending");
  });

  it("seul le coordinateur ouvre un vote, et il faut au moins 2 votants", async () => {
    const ctx = await loadFixture(withCandidate);
    await expect(ctx.p.connect(ctx.bank).openAdmissionVote(ctx.candidate.address, true, true, true, J))
      .to.be.revertedWithCustomError(ctx.p, "AccessControlUnauthorizedAccount");
    const empty = await deployAll({ founders: 1 });
    await empty.participants.connect(empty.bank).requestMembership(...orgRequest("b"));
    await expect(empty.participants.openAdmissionVote(empty.bank.address, true, true, true, J))
      .to.be.revertedWithCustomError(empty.participants, "NotEnoughVoters");
  });
});

describe("Vote des membres sur les suspensions", () => {
  it("suspend immédiatement, puis maintient la suspension si les autres membres la confirment", async () => {
    const ctx = await loadFixture(withCandidate);
    await ctx.p.suspend(ctx.mallory.address, J);
    expect(await ctx.p.isActive(ctx.mallory.address)).to.equal(false);
    const b = await ctx.p.getBallot(ctx.mallory.address);
    expect([b.kind, b.eligible, b.required]).to.deep.equal([1n, 4n, 3n]); // sans le membre concerné
    await expect(ctx.vote(ctx.mallory, false, ctx.mallory)).to.be.revertedWithCustomError(ctx.p, "NotEligible");
    for (const m of [ctx.bank, ctx.hospital, ctx.telecom]) await ctx.vote(m, true, ctx.mallory);
    expect(await ctx.status(ctx.mallory)).to.equal(S.Suspended);
    expect((await ctx.p.getBallot(ctx.mallory.address)).open).to.equal(false);
  });

  it("lève la suspension si les membres ne la confirment pas", async () => {
    const ctx = await loadFixture(withCandidate);
    await ctx.p.suspend(ctx.cert.address, J);
    await time.increase(7 * DAY + 1);
    await expect(ctx.p.closeVote(ctx.cert.address)).to.emit(ctx.p, "MemberReactivated");
    expect(await ctx.status(ctx.cert)).to.equal(S.Active);
  });

  it("le coordinateur ne peut pas abaisser le seuil d'une admission en suspendant des membres", async () => {
    const ctx = await loadFixture(withCandidate);
    await ctx.p.suspend(ctx.telecom.address, J);
    await ctx.p.suspend(ctx.cert.address, J);
    await ctx.open();
    expect((await ctx.p.getBallot(ctx.candidate.address)).required).to.equal(4n);
  });

  it("une réactivation par le coordinateur annule le vote en cours", async () => {
    const ctx = await loadFixture(withCandidate);
    await ctx.p.suspend(ctx.cert.address, J);
    await ctx.p.reactivate(ctx.cert.address, J);
    await expect(ctx.vote(ctx.bank, true, ctx.cert)).to.be.revertedWithCustomError(ctx.p, "VoteNotOpen");
    expect(await ctx.status(ctx.cert)).to.equal(S.Active);
  });
});
