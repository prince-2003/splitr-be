import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { Group } from '@/models/group';
import {
  acceptDirectGroup,
  addMember,
  declineDirectGroup,
  joinGroup,
  kickMember,
  leaveGroup,
  ensureDirectGroup,
  updateGroup,
} from '@/services/group';
import { addExpenseToGroup, recordSettlement } from '@/services/expenses';
import { createNudge, NUDGE_RECIPIENT_DAILY_CAP } from '@/services/nudges';
import { deleteMyAccount } from '@/services/user';
import { webPushTransport } from '@/utils/webPush';
import * as wsMod from '@/ws/deviceAuthWs';
import { InMemoryMongoStore } from './helpers/inMemoryDb';
import { generateTestKeyPair, newObjectId } from './helpers/testUtils';

const keyEntry = (kp = generateTestKeyPair()) => ({
  kid: kp.kid,
  jwk: kp.publicKeyJwk,
  label: 'Phone',
  trustedForAccount: true,
});

function setup(t: any) {
  const db = new InMemoryMongoStore();
  db.install(t);
  const invEvents: { ids: string[]; keys: string[][] }[] = [];
  t.mock.method(wsMod, 'notifyQueryInvalidation', (ids: string[], keys: string[][]) => {
    invEvents.push({ ids, keys });
    return true;
  });
  t.mock.method(wsMod, 'notifyTrustedQueryInvalidation', () => true);
  t.mock.method(wsMod, 'notifyGroupKicked', () => true);
  t.mock.method(webPushTransport, 'send', async () => ({ statusCode: 201 }));
  return { db, invEvents };
}

function seedDirect(db: InMemoryMongoStore) {
  const aliceId = newObjectId();
  const bobId = newObjectId();
  const groupId = newObjectId();
  const expenseId = newObjectId();
  const aliceKey = keyEntry();
  db.collections.persons.push(
    { _id: aliceId, name: 'Alice', email: 'alice@direct.test', publicKeys: [aliceKey] },
    { _id: bobId, name: 'Bob', email: 'bob@direct.test', publicKeys: [keyEntry()] }
  );
  db.collections.groups.push({
    _id: groupId,
    name: 'Alice & Bob',
    category: 'default',
    owner: aliceId,
    members: [aliceId, bobId],
    directPairKey: [aliceId, bobId].sort().join(':'),
    groupSecret: 'direct-secret',
    archivedAt: null,
  });
  db.collections.balances.push(
    { _id: newObjectId(), person: aliceId, group: groupId, amount: 25, amountPaise: 2500, publicKeys: [aliceKey] },
    { _id: newObjectId(), person: bobId, group: groupId, amount: -25, amountPaise: -2500, publicKeys: [keyEntry()] }
  );
  db.collections.expenses.push({
    _id: expenseId,
    group: groupId,
    description: 'Dinner',
    amount: 50,
    paidBy: aliceId,
  });
  return { aliceId, bobId, groupId, expenseId, aliceKey };
}

describe('1:1 ledger conversion', () => {
  it('addMember converts a direct ledger into a normal group (key freed, name, owner, history kept)', async (t) => {
    const { db, invEvents } = setup(t);
    const { aliceId, bobId, groupId, expenseId } = seedDirect(db);

    const res = await addMember(
      groupId,
      { name: 'Carol', email: 'carol@direct.test' } as any,
      { personId: bobId }
    );
    assert.ok(res.group);
    assert.equal((res.group as any).isDirect, false);
    assert.equal(res.convertedFromDirect, true);
    const doc = db.collections.groups.find((g) => g._id === groupId);
    assert.equal(doc.members.length, 3);
    assert.equal('directPairKey' in doc, false);
    assert.ok(doc.convertedFromDirectAt);
    assert.equal(doc.name, 'Alice, Bob & Carol');
    assert.equal(String(doc.owner), aliceId);
    // History & balances kept
    assert.ok(db.collections.expenses.some((e) => e._id === expenseId));
    assert.equal(db.collections.balances.find((b) => b.person === aliceId).amountPaise, 2500);
    assert.equal(db.collections.balances.find((b) => b.person === bobId).amountPaise, -2500);
    // Both original members' group lists are invalidated
    for (const id of [aliceId, bobId]) {
      assert.ok(
        invEvents.some((e) => e.ids.includes(id) && e.keys.some((k) => k.join(':') === `user:${id}:groups`))
      );
    }
    // Edit restrictions lift after conversion
    const edited = await updateGroup(groupId, aliceId, { name: 'Flatmates' });
    assert.equal(edited.name, 'Flatmates');
    assert.equal(edited.isDirect, false);

    // A fresh 1:1 between Alice and Bob can be created afterwards
    const fresh = await ensureDirectGroup(aliceId, bobId, { kid: undefined });
    assert.equal(fresh.created, true);
    assert.notEqual(String(fresh.group._id), groupId);
    assert.equal(fresh.group.isDirect, true);
    const freshDoc = db.collections.groups.find((g) => String(g._id) === String(fresh.group._id));
    assert.equal(freshDoc.directPairKey, [aliceId, bobId].sort().join(':'));
  });

  it('addMember keeps a custom name and assigns the acting member as owner when owner is missing', async (t) => {
    const { db } = setup(t);
    const { aliceId, bobId, groupId } = seedDirect(db);
    const g = db.collections.groups.find((x) => x._id === groupId);
    g.name = 'Goa crew';
    delete g.owner;
    await addMember(groupId, { name: 'Carol', email: 'carol@direct.test' } as any, { personId: bobId });
    const doc = db.collections.groups.find((x) => x._id === groupId);
    assert.equal(doc.name, 'Goa crew');
    assert.equal(String(doc.owner), bobId);
    assert.notEqual(String(doc.owner), aliceId);
  });

  it('joinGroup via invite link converts a direct ledger as well', async (t) => {
    const { db } = setup(t);
    const { aliceId, groupId } = seedDirect(db);
    const out = await joinGroup(groupId, {
      name: 'Dave',
      email: 'dave@direct.test',
      publicKeyJwk: generateTestKeyPair().publicKeyJwk,
    });
    assert.equal(out.group?.isDirect, false);
    assert.equal(out.group?.members.length, 3);
    const doc = db.collections.groups.find((x) => x._id === groupId);
    assert.equal(doc.directPairKey, undefined);
    assert.equal(doc.name, 'Alice, Bob & Dave');
    assert.equal(String(doc.owner), aliceId);
  });

  it('kick/leave on a 2-member direct ledger are rejected with 400', async (t) => {
    const { db } = setup(t);
    const { aliceId, bobId, groupId } = seedDirect(db);
    db.collections.balances.forEach((b) => {
      b.amount = 0;
      b.amountPaise = 0;
    });
    await assert.rejects(() => leaveGroup(groupId, bobId), (err: any) => {
      assert.equal(err.statusCode ?? err.status, 400);
      assert.match(err.message, /Leave isn't available for 1:1 ledgers/);
      return true;
    });
    await assert.rejects(() => kickMember(groupId, aliceId, bobId), (err: any) => {
      assert.equal(err.statusCode ?? err.status, 400);
      assert.match(err.message, /1:1 ledger/);
      return true;
    });
  });

  it('ensureDirectGroup heals a stale doc whose pair key no longer matches its members', async (t) => {
    const { db } = setup(t);
    const { aliceId, bobId, groupId } = seedDirect(db);
    const carolId = newObjectId();
    db.collections.persons.push({ _id: carolId, name: 'Carol', email: 'carol@direct.test', publicKeys: [] });
    const stale = db.collections.groups.find((x) => x._id === groupId);
    stale.members.push(carolId); // pre-fix data: third member added while still keyed as direct

    const res = await ensureDirectGroup(aliceId, bobId, { kid: undefined });
    assert.equal(res.created, true);
    assert.notEqual(String(res.group._id), groupId);
    const staleAfter = db.collections.groups.find((x) => x._id === groupId);
    assert.equal(staleAfter.directPairKey, undefined);
    assert.equal(staleAfter.members.length, 3);
    // Idempotent: second call reuses the fresh ledger
    const again = await ensureDirectGroup(aliceId, bobId, { kid: undefined });
    assert.equal(again.created, false);
    assert.equal(String(again.group._id), String(res.group._id));
  });

  it('a converted group shrinking back to 2 members is not re-adopted as a 1:1', async (t) => {
    const { db } = setup(t);
    const { aliceId, bobId, groupId } = seedDirect(db);
    await addMember(groupId, { name: 'Carol', email: 'carol@direct.test' } as any, { personId: aliceId });
    const carol = db.collections.persons.find((p) => p.email === 'carol@direct.test');
    await kickMember(groupId, aliceId, String(carol._id));
    const res = await ensureDirectGroup(aliceId, bobId, { kid: undefined });
    assert.equal(res.created, true);
    assert.notEqual(String(res.group._id), groupId);
  });
});

describe('direct ledger with an already-registered friend needs their OK', () => {
  it("creates it pending, hides the friend's identity from the creator, and blocks money until they accept", async (t) => {
    const { db } = setup(t);
    const aliceId = newObjectId();
    const bobId = newObjectId();
    db.collections.persons.push(
      { _id: aliceId, name: 'Alice', email: 'alice@pending.test', publicKeys: [keyEntry()] },
      { _id: bobId, name: 'Bob', email: 'bob@pending.test', upiId: 'bob@okbank', publicKeys: [keyEntry()] }
    );

    const created: any = await ensureDirectGroup(aliceId, bobId, { kid: undefined }, 'bob@pending.test');
    assert.equal(created.created, true);
    assert.equal(created.group.directPendingAcceptBy, bobId);
    const bobAsSeenByAlice = created.group.members.find((m: any) => String(m._id) === bobId);
    assert.equal(bobAsSeenByAlice.name, 'Pending invite');
    assert.equal(bobAsSeenByAlice.upiId, undefined);
    assert.equal(
      db.collections.groups.find((g: any) => String(g._id) === String(created.group._id)).directPendingAcceptBy,
      bobId
    );

    const groupId = String(created.group._id);

    // Bob self-syncing (what his own client does just to render the accept screen) does NOT
    // itself count as acceptance: Alice still sees him masked afterwards.
    const asBob: any = await ensureDirectGroup(bobId, aliceId, { kid: undefined }, 'alice@pending.test');
    assert.equal(asBob.group.members.find((m: any) => String(m._id) === aliceId).name, 'Alice');
    const aliceRecheck: any = await ensureDirectGroup(aliceId, bobId, { kid: undefined }, 'bob@pending.test');
    assert.equal(aliceRecheck.group.members.find((m: any) => String(m._id) === bobId).name, 'Pending invite');

    const split = (amount: number) => [
      { id: aliceId, share: amount / 2 },
      { id: bobId, share: amount / 2 },
    ];
    await assert.rejects(
      () => addExpenseToGroup(groupId, { description: 'x', amount: 10, paid_by: aliceId, split_details: split(10) } as any, { personId: aliceId }),
      /Waiting for them to accept/
    );
    await assert.rejects(
      () => recordSettlement(groupId, bobId, aliceId, 5, undefined, { personId: bobId }),
      /Waiting for them to accept/
    );
    await assert.rejects(() => createNudge(groupId, aliceId, bobId), /Waiting for them to accept/);

    // The creator cannot accept or decline on the invited person's behalf.
    await assert.rejects(() => acceptDirectGroup(groupId, aliceId), /Only the invited person/);
    await assert.rejects(() => declineDirectGroup(groupId, aliceId), /Only the invited person/);

    const accepted: any = await acceptDirectGroup(groupId, bobId);
    assert.equal(accepted.directPendingAcceptBy, null);
    assert.equal(accepted.members.find((m: any) => String(m._id) === bobId).upiId, 'bob@okbank');

    await assert.doesNotReject(() =>
      addExpenseToGroup(groupId, { description: 'x', amount: 10, paid_by: aliceId, split_details: split(10) } as any, { personId: aliceId })
    );
  });

  it('a decline keeps the ledger permanently inert for both sides', async (t) => {
    const { db } = setup(t);
    const aliceId = newObjectId();
    const bobId = newObjectId();
    db.collections.persons.push(
      { _id: aliceId, name: 'Alice', email: 'alice@decline.test', publicKeys: [keyEntry()] },
      { _id: bobId, name: 'Bob', email: 'bob@decline.test', publicKeys: [keyEntry()] }
    );
    const created: any = await ensureDirectGroup(aliceId, bobId, { kid: undefined }, 'bob@decline.test');
    const groupId = String(created.group._id);

    const declined: any = await declineDirectGroup(groupId, bobId);
    // Who was invited is still on record, so the UI can say "Bob declined", not just "declined".
    assert.equal(declined.directPendingAcceptBy, bobId.toString());
    assert.notEqual(declined.directDeclinedAt, null);

    await assert.rejects(
      () => addExpenseToGroup(groupId, { description: 'x', amount: 10, paid_by: aliceId, split_details: [{ id: aliceId, share: 10 }] } as any, { personId: aliceId }),
      /declined/
    );
    // Bob can't later "re-accept" what he declined — decline is terminal.
    await assert.rejects(() => acceptDirectGroup(groupId, bobId), /already declined/);
    // Nor decline it again.
    await assert.rejects(() => declineDirectGroup(groupId, bobId), /already declined/);
  });

  it('skips the pending step for a friend you already share a group with (the everyday case)', async (t) => {
    const { db } = setup(t);
    const aliceId = newObjectId();
    const bobId = newObjectId();
    db.collections.persons.push(
      { _id: aliceId, name: 'Alice', email: 'alice@shared.test', publicKeys: [keyEntry()] },
      { _id: bobId, name: 'Bob', email: 'bob@shared.test', upiId: 'bob@okbank', publicKeys: [keyEntry()] }
    );
    // They already share an ordinary group, so they already know each other.
    db.collections.groups.push({
      _id: newObjectId(),
      name: 'Goa trip',
      category: 'trip',
      owner: aliceId,
      members: [aliceId, bobId],
      groupSecret: 'sec',
      archivedAt: null,
      createdAt: new Date(),
    });

    const created: any = await ensureDirectGroup(aliceId, bobId, { kid: undefined });
    assert.equal(created.group.directPendingAcceptBy, null);
    assert.equal(created.group.members.find((m: any) => String(m._id) === bobId).name, 'Bob');
    await assert.doesNotReject(() =>
      addExpenseToGroup(
        String(created.group._id),
        { description: 'x', amount: 10, paid_by: aliceId, split_details: [{ id: aliceId, share: 5 }, { id: bobId, share: 5 }] } as any,
        { personId: aliceId }
      )
    );
  });

  it('skips the pending step for a friend who never registered a device, as before', async (t) => {
    const { db } = setup(t);
    const aliceId = newObjectId();
    const bobId = newObjectId();
    db.collections.persons.push(
      { _id: aliceId, name: 'Alice', email: 'alice@new.test', publicKeys: [keyEntry()] },
      { _id: bobId, name: 'Bob', email: 'bob@new.test', publicKeys: [] }
    );
    const created: any = await ensureDirectGroup(aliceId, bobId, { kid: undefined }, 'bob@new.test');
    assert.equal(created.group.directPendingAcceptBy, null);
    await assert.doesNotReject(() =>
      addExpenseToGroup(
        String(created.group._id),
        { description: 'x', amount: 10, paid_by: aliceId, split_details: [{ id: aliceId, share: 10 }] } as any,
        { personId: aliceId }
      )
    );
  });
});

describe('a 2-person group is never silently adopted as a 1:1 ledger unless it genuinely predates the feature', () => {
  it('heals a group created before the cutoff (true legacy data)', async (t) => {
    const { db } = setup(t);
    const aliceId = newObjectId();
    const bobId = newObjectId();
    db.collections.persons.push(
      { _id: aliceId, name: 'Alice', email: 'alice@legacy.test', publicKeys: [] },
      { _id: bobId, name: 'Bob', email: 'bob@legacy.test', publicKeys: [] }
    );
    const oldGroupId = newObjectId();
    db.collections.groups.push({
      _id: oldGroupId,
      name: 'Old ledger',
      category: 'default',
      owner: aliceId,
      members: [aliceId, bobId],
      groupSecret: 'sec',
      archivedAt: null,
      createdAt: new Date('2026-11-01T00:00:00.000Z'),
    });
    const healed: any = await ensureDirectGroup(aliceId, bobId, { kid: undefined }, 'bob@legacy.test');
    assert.equal(String(healed.group._id), oldGroupId);
    assert.equal(healed.created, false);
  });

  it('leaves alone a plain 2-person group created under current rules', async (t) => {
    const { db } = setup(t);
    const aliceId = newObjectId();
    const bobId = newObjectId();
    db.collections.persons.push(
      { _id: aliceId, name: 'Alice', email: 'alice@fresh.test', publicKeys: [] },
      { _id: bobId, name: 'Bob', email: 'bob@fresh.test', publicKeys: [] }
    );
    const freshGroupId = newObjectId();
    db.collections.groups.push({
      _id: freshGroupId,
      name: 'Flatmates',
      category: 'default',
      owner: aliceId,
      members: [aliceId, bobId],
      groupSecret: 'sec',
      archivedAt: null,
      createdAt: new Date(),
    });
    const result: any = await ensureDirectGroup(aliceId, bobId, { kid: undefined }, 'bob@fresh.test');
    assert.equal(result.created, true);
    assert.notEqual(String(result.group._id), freshGroupId);
    const untouched = db.collections.groups.find((g: any) => String(g._id) === freshGroupId);
    assert.equal(untouched.directPairKey, undefined);
  });
});

function seedDebtGroup(db: InMemoryMongoStore, debtorId: string, creditorIds: string[]) {
  const groupId = newObjectId();
  db.collections.groups.push({
    _id: groupId,
    name: `G-${groupId.slice(-4)}`,
    category: 'trip',
    owner: creditorIds[0],
    members: [debtorId, ...creditorIds],
    groupSecret: 'sec',
    archivedAt: null,
  });
  const total = 500 * creditorIds.length;
  db.collections.balances.push({
    _id: newObjectId(),
    person: debtorId,
    group: groupId,
    amount: -total / 100,
    amountPaise: -total,
    publicKeys: [],
  });
  for (const c of creditorIds) {
    db.collections.balances.push({ _id: newObjectId(), person: c, group: groupId, amount: 5, amountPaise: 500, publicKeys: [] });
  }
  return groupId;
}

describe('nudge rate limits', () => {
  it('limits sender->recipient to one nudge per 24h across all groups', async (t) => {
    const { db } = setup(t);
    const debtor = newObjectId();
    const creditor = newObjectId();
    db.collections.persons.push(
      { _id: debtor, name: 'Deb', email: 'deb@n.test', publicKeys: [] },
      { _id: creditor, name: 'Cred', email: 'cred@n.test', publicKeys: [] }
    );
    const g1 = seedDebtGroup(db, debtor, [creditor]);
    const g2 = seedDebtGroup(db, debtor, [creditor]);
    const first = await createNudge(g1, creditor, debtor);
    assert.equal(first.amountPaise, 500);
    await assert.rejects(() => createNudge(g2, creditor, debtor), (err: any) => {
      assert.equal(err.statusCode ?? err.status, 429);
      assert.match(err.message, /already sent this person a reminder/);
      return true;
    });
    // Debt validation still applies first
    await assert.rejects(() => createNudge(g1, debtor, creditor), /at least ₹1.00/);
    assert.equal(db.collections.nudges.length, 1);
  });

  it(`caps a recipient at ${NUDGE_RECIPIENT_DAILY_CAP} nudges per 24h across senders and groups`, async (t) => {
    const { db } = setup(t);
    const debtor = newObjectId();
    db.collections.persons.push({ _id: debtor, name: 'Deb', email: 'deb2@n.test', publicKeys: [] });
    const creditors = Array.from({ length: NUDGE_RECIPIENT_DAILY_CAP + 1 }, (_, i) => {
      const id = newObjectId();
      db.collections.persons.push({ _id: id, name: `C${i}`, email: `c${i}@n.test`, publicKeys: [] });
      return id;
    });
    // One group per creditor so each one is a direct simplified edge
    const groups = creditors.map((c) => seedDebtGroup(db, debtor, [c]));
    for (let i = 0; i < NUDGE_RECIPIENT_DAILY_CAP; i++) {
      await createNudge(groups[i], creditors[i], debtor);
    }
    const last = NUDGE_RECIPIENT_DAILY_CAP;
    await assert.rejects(() => createNudge(groups[last], creditors[last], debtor), (err: any) => {
      assert.equal(err.statusCode ?? err.status, 429);
      assert.match(err.message, /already received several reminders/);
      return true;
    });
    assert.equal(db.collections.nudges.length, NUDGE_RECIPIENT_DAILY_CAP);
  });

  it('concurrent duplicate nudges produce exactly one nudge', async (t) => {
    const { db } = setup(t);
    const debtor = newObjectId();
    const creditor = newObjectId();
    db.collections.persons.push(
      { _id: debtor, name: 'Deb', email: 'deb3@n.test', publicKeys: [] },
      { _id: creditor, name: 'Cred', email: 'cred3@n.test', publicKeys: [] }
    );
    const g1 = seedDebtGroup(db, debtor, [creditor]);
    const g2 = seedDebtGroup(db, debtor, [creditor]);
    const results = await Promise.allSettled([
      createNudge(g1, creditor, debtor),
      createNudge(g1, creditor, debtor),
      createNudge(g2, creditor, debtor),
    ]);
    assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1);
    for (const r of results) {
      if (r.status === 'rejected') assert.equal((r.reason as any).statusCode ?? (r.reason as any).status, 429);
    }
    assert.equal(db.collections.nudges.length, 1);
  });
});

describe('account deletion owner transfer', () => {
  it('hands ownership to the longest-standing remaining member (earliest in members), claimed or not', async (t) => {
    const { db } = setup(t);
    const ownerId = newObjectId();
    const unclaimedId = newObjectId();
    const claimedId = newObjectId();
    db.collections.persons.push(
      { _id: ownerId, name: 'Olive', email: 'olive@del.test', publicKeys: [keyEntry()] },
      { _id: unclaimedId, name: 'Una', email: 'una@del.test', publicKeys: [] },
      { _id: claimedId, name: 'Cleo', email: 'cleo@del.test', publicKeys: [] }
    );
    const g1 = newObjectId(); // unclaimed joined before claimed
    const g2 = newObjectId(); // only unclaimed remain
    db.collections.groups.push(
      { _id: g1, name: 'Trip', category: 'trip', owner: ownerId, members: [ownerId, unclaimedId, claimedId], groupSecret: 's1', archivedAt: null },
      { _id: g2, name: 'Solo-ish', category: 'trip', owner: ownerId, members: [ownerId, unclaimedId], groupSecret: 's2', archivedAt: null }
    );
    const zero = { amount: 0, amountPaise: 0 };
    db.collections.balances.push(
      { _id: newObjectId(), person: ownerId, group: g1, ...zero, publicKeys: [keyEntry()] },
      { _id: newObjectId(), person: unclaimedId, group: g1, ...zero, publicKeys: [], claimToken: 'tok-1' },
      { _id: newObjectId(), person: claimedId, group: g1, ...zero, publicKeys: [keyEntry()] },
      { _id: newObjectId(), person: ownerId, group: g2, ...zero, publicKeys: [keyEntry()] },
      { _id: newObjectId(), person: unclaimedId, group: g2, ...zero, publicKeys: [], claimToken: 'tok-2' }
    );

    await deleteMyAccount(ownerId, { confirmEmail: 'olive@del.test' });

    const g1After = db.collections.groups.find((g) => g._id === g1);
    assert.equal(String(g1After.owner), unclaimedId);
    assert.equal(g1After.members.includes(ownerId), false);

    const g2After = db.collections.groups.find((g) => g._id === g2);
    assert.equal(String(g2After.owner), unclaimedId);
    assert.equal(g2After.members.includes(ownerId), false);
    assert.ok(g2After.groupSecretExpiresAt, 'rotation stamps a fresh invite expiry');
  });

  it('skips already-deleted members and picks the earliest remaining one', async (t) => {
    const { db } = setup(t);
    const ownerId = newObjectId();
    const goneId = newObjectId();
    const earlyId = newObjectId();
    const lateId = newObjectId();
    db.collections.persons.push(
      { _id: ownerId, name: 'Olive', email: 'olive2@del.test', publicKeys: [keyEntry()] },
      { _id: goneId, name: 'Deleted user', email: 'deleted_gone@deleted.splitr.local', publicKeys: [] },
      { _id: earlyId, name: 'Early', email: 'early@del.test', publicKeys: [] },
      { _id: lateId, name: 'Late', email: 'late@del.test', publicKeys: [keyEntry()] }
    );
    const g = newObjectId();
    db.collections.groups.push({
      _id: g, name: 'Trip', category: 'trip', owner: ownerId,
      members: [ownerId, goneId, earlyId, lateId], groupSecret: 's', archivedAt: null,
    });
    await deleteMyAccount(ownerId, { confirmEmail: 'olive2@del.test' });
    const after = db.collections.groups.find((x) => x._id === g);
    assert.equal(String(after.owner), earlyId);
  });
});

// Keep the model import referenced for type-only environments.
void Group;
