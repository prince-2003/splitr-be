import mongoose from "mongoose";
import { Balance } from "@/models/balance";
import { Group } from "@/models/group";
import { Person } from "@/models/user";
import { generateToken, safeStringEqual } from "@/utils/crypto";
import { newClaimTokenExpiry, newGroupInviteExpiry } from "@/utils/inviteExpiry";
import { runInTransaction } from "@/utils/db";
import { isDeletedAccountEmail } from "@/utils/accountConstants";
import { capGroupKeys, MAX_DEVICES, matchesKid } from "@/utils/deviceKeys";
import { BadRequestError, ForbiddenError, NotFoundError } from "@/utils/errors";
import { serializeError } from "@/utils/logger";
import { sendPushToPerson } from "@/utils/webPush";
import { notifyQueryInvalidation } from "@/ws/deviceAuthWs";
import {
  buildDeviceEntry,
  emitGroupAndMembersInvalidation,
  formatSafeGroup,
  groupLogger,
  isDuplicateKeyError,
  maskPendingDirectMember,
  personHasAccountCredentials,
} from "./shared";
import type { Jwk } from "@/utils/crypto";
import type { KeyEntry } from "@/utils/deviceKeys";
import type { MemberDoc } from "./shared";

/**
 * `directPairKey` has existed since this date: any 2-member group created on or after it was
 * created under the current rules (deliberately direct, or deliberately not) and must never be
 * silently re-adopted as a 1:1 ledger by the legacy-healing match below.
 */
const LEGACY_DIRECT_ADOPTION_CUTOFF = new Date("2026-12-06T00:00:00.000Z");

export const resolveCallerDirectDeviceEntries = async (
  meId: string,
  mePublicKeys: KeyEntry[],
  callerDevice?: { kid?: string; jwk?: Jwk; label?: string }
): Promise<Array<KeyEntry & { kid: string }>> => {
  if (callerDevice?.jwk) {
    return [
      buildDeviceEntry(callerDevice.jwk, {
        kid: callerDevice.kid,
        label: callerDevice.label,
      }),
    ];
  }

  const personEntries = Array.isArray(mePublicKeys) ? mePublicKeys : [];
  if (callerDevice?.kid) {
    const matched = personEntries.find((e) =>
      matchesKid(callerDevice.kid!, e?.jwk || e, e?.kid)
    );
    if (matched) {
      const jwk = matched.jwk || matched;
      if (jwk?.x && jwk?.y) {
        return [
          buildDeviceEntry(jwk, {
            label: callerDevice.label || matched.label,
            addedAt: matched.addedAt,
          }),
        ];
      }
    }

    const canQueryBalances =
      mongoose.connection.readyState === 1 || Boolean((Balance.find as { mock?: unknown }).mock);
    if (canQueryBalances) {
      const balances = await Balance.find({
        person: meId,
        "publicKeys.0": { $exists: true },
      })
        .select("publicKeys")
        .lean();
      for (const b of balances || []) {
        const entries: KeyEntry[] = Array.isArray(b?.publicKeys) ? b.publicKeys : [];
        const found = entries.find(
          (e) =>
            e &&
            e.trustedForAccount !== false &&
            matchesKid(callerDevice.kid!, e.jwk || e, e.kid)
        );
        if (found) {
          const jwk = found.jwk || found;
          if (jwk?.x && jwk?.y) {
            return [
              buildDeviceEntry(jwk, {
                label: callerDevice.label || found.label,
                addedAt: found.addedAt,
              }),
            ];
          }
        }
      }
    }
    return [];
  }

  const entries: Array<KeyEntry & { kid: string }> = [];
  for (const entry of personEntries) {
    const jwk = entry?.jwk || entry;
    if (!jwk?.x || !jwk?.y) continue;
    try {
      entries.push(
        buildDeviceEntry(jwk, { label: entry.label, addedAt: entry.addedAt })
      );
    } catch (err) {
      groupLogger.warn("group.direct.invalid_stored_device_key", {
        personId: meId,
        kid: entry?.kid,
        error: serializeError(err),
      });
    }
  }
  return entries.slice(-MAX_DEVICES);
};

export const mergeBalanceDeviceEntries = async (
  balance: { _id: mongoose.Types.ObjectId; publicKeys?: KeyEntry[]; claimToken?: string | null },
  entries: Array<KeyEntry & { kid: string }>
) => {
  const keys: KeyEntry[] = Array.isArray(balance.publicKeys)
    ? [...balance.publicKeys]
    : [];
  let changed = false;
  for (const entry of entries) {
    const alreadyPresent = keys.some((k) =>
      matchesKid(entry.kid, k?.jwk || k, k?.kid)
    );
    if (!alreadyPresent) {
      keys.push(entry);
      changed = true;
    }
  }
  if (changed || balance.claimToken) {
    await Balance.updateOne(
      { _id: balance._id },
      {
        $set: {
          publicKeys: capGroupKeys(keys, entries).keys,
          claimToken: null,
          claimTokenExpiresAt: null,
        },
      }
    );
  }
};

export async function ensureDirectGroup(
  meId: string,
  friendId: string,
  callerDevice?: { kid?: string; jwk?: Jwk; label?: string },
  friendEmail?: string
) {
  const meIdStr = meId.toString();
  const friendIdStr = friendId.toString();
  if (meIdStr === friendIdStr) {
    throw new BadRequestError("You cannot split with yourself.");
  }

  const [me, friend] = await Promise.all([
    Person.findById(meIdStr).select("name email upiId publicKeys").lean(),
    Person.findById(friendIdStr)
      .select("name email upiId publicKeys passkeys recoveryCodes")
      .lean(),
  ]);
  if (!me || !friend) {
    throw new NotFoundError("Friend not found.");
  }
  if (isDeletedAccountEmail(friend.email)) {
    throw new BadRequestError("This account has been deleted.");
  }

  const sharesGroup = Boolean(
    await Group.exists({ members: { $all: [meIdStr, friendIdStr] } })
  );
  if (!sharesGroup) {
    const providedEmail = friendEmail?.trim().toLowerCase();
    const targetEmail = (friend.email || "").trim().toLowerCase();
    if (!providedEmail || !targetEmail || !safeStringEqual(providedEmail, targetEmail)) {
      throw new ForbiddenError(
        "Please confirm your friend's email or share a group first."
      );
    }
  }

  // A friend who already owns account-level credentials never gets a claimToken handed to the
  // caller (that would let the caller bind their own key to the friend's slot). The friend unlocks
  // the group from their own trusted device via POST /users/device-auth/unlock-invited instead.
  const friendIsRegistered = personHasAccountCredentials(friend);
  const issueFriendToken = () => (friendIsRegistered ? null : generateToken());

  const pairKey = [meIdStr, friendIdStr].sort().join(":");
  const meDeviceEntries = await resolveCallerDirectDeviceEntries(
    meIdStr,
    me.publicKeys || [],
    callerDevice
  );

  const queryExistingDirectGroup = () =>
    Group.findOne({
      $or: [
        { directPairKey: pairKey },
        {
          // Legacy 2-member ledgers created before directPairKey existed. A group that was
          // converted from a 1:1 (someone was added) is a normal group and never re-adopted, and
          // nor is any group created after the cutoff: those were made under the current rules,
          // so a bare 2-person "default" group is exactly what its creator intended it to be.
          members: { $all: [meIdStr, friendIdStr], $size: 2 },
          category: "default",
          convertedFromDirectAt: { $exists: false },
          createdAt: { $lt: LEGACY_DIRECT_ADOPTION_CUTOFF },
        },
      ],
    })
      .select("+groupSecret")
      .populate<{ members: MemberDoc[] }>("members", "name upiId email")
      .lean();

  const isExactPair = (doc: { members?: Array<mongoose.Types.ObjectId | MemberDoc> } | null): boolean => {
    const ids = (Array.isArray(doc?.members) ? doc.members : [])
      .map((m) => (m?._id ?? m)?.toString())
      .filter(Boolean);
    return (
      ids.length === 2 && ids.includes(meIdStr) && ids.includes(friendIdStr)
    );
  };

  /**
   * Returns the live 1:1 ledger for the pair. A stale doc that still holds the pair key but whose
   * members no longer are exactly the pair (e.g. a third person was added before conversion
   * existed, or the friend was removed) is healed by releasing its key so a correct ledger can be
   * found or created; its history stays on the (now normal) group.
   */
  const findExistingDirectGroup = async () => {
    for (let attempt = 0; attempt < 3; attempt++) {
      const doc = await queryExistingDirectGroup();
      if (!doc || isExactPair(doc)) return doc;
      await Group.updateOne(
        { _id: doc._id, directPairKey: pairKey },
        {
          $unset: { directPairKey: 1 },
          ...(Array.isArray(doc.members) && doc.members.length > 2
            ? { $set: { convertedFromDirectAt: new Date() } }
            : {}),
        }
      );
      groupLogger.warn("group.direct.stale_pair_key_released", {
        groupId: doc._id?.toString(),
        memberCount: Array.isArray(doc.members) ? doc.members.length : 0,
      });
      emitGroupAndMembersInvalidation(
        (doc.members || []).map((m) => (m?._id ?? m).toString()),
        doc._id.toString()
      );
    }
    return null;
  };

  const syncExistingDirectGroupState = async (
    existing: NonNullable<Awaited<ReturnType<typeof findExistingDirectGroup>>>
  ) => {
    const groupId = existing._id.toString();
    if (!existing.directPairKey) {
      try {
        await Group.updateOne(
          { _id: existing._id },
          { $set: { directPairKey: pairKey } }
        );
      } catch (err) {
        if (!isDuplicateKeyError(err)) throw err;
      }
    }

    const meBal = await Balance.findOne({
      person: meIdStr,
      group: groupId,
    }).lean();
    if (!meBal) {
      const meToken = meDeviceEntries.length > 0 ? null : generateToken();
      try {
        await Balance.create({
          person: meIdStr,
          group: groupId,
          amount: 0,
          amountPaise: 0,
          publicKeys: meDeviceEntries,
          claimToken: meToken,
          claimTokenExpiresAt: meToken ? newClaimTokenExpiry() : null,
        });
      } catch (err) {
        if (!isDuplicateKeyError(err)) throw err;
        const retryMeBal = await Balance.findOne({
          person: meIdStr,
          group: groupId,
        }).lean();
        if (retryMeBal && meDeviceEntries.length > 0) {
          await mergeBalanceDeviceEntries(retryMeBal, meDeviceEntries);
        }
      }
    } else if (meDeviceEntries.length > 0) {
      await mergeBalanceDeviceEntries(meBal, meDeviceEntries);
    }

    let friendClaimToken: string | null = null;
    let friendClaimTokenExpiresAt: Date | null = null;
    const friendBal = await Balance.findOne({
      person: friendIdStr,
      group: groupId,
    }).lean();
    if (!friendBal) {
      friendClaimToken = issueFriendToken();
      friendClaimTokenExpiresAt = friendClaimToken ? newClaimTokenExpiry() : null;
      try {
        await Balance.create({
          person: friendIdStr,
          group: groupId,
          amount: 0,
          amountPaise: 0,
          claimToken: friendClaimToken,
          claimTokenExpiresAt: friendClaimTokenExpiresAt,
          publicKeys: [],
        });
      } catch (err) {
        if (!isDuplicateKeyError(err)) throw err;
        const retryFriendBal = await Balance.findOne({
          person: friendIdStr,
          group: groupId,
        }).lean();
        if (retryFriendBal) {
          const hasKey =
            Array.isArray(retryFriendBal.publicKeys) &&
            retryFriendBal.publicKeys.length > 0;
          friendClaimToken =
            hasKey || friendIsRegistered ? null : retryFriendBal.claimToken || null;
          friendClaimTokenExpiresAt = friendClaimToken
            ? retryFriendBal.claimTokenExpiresAt ?? null
            : null;
        }
      }
    } else {
      const friendHasKey =
        Array.isArray(friendBal.publicKeys) && friendBal.publicKeys.length > 0;
      if (!friendHasKey) {
        if (friendIsRegistered) {
          if (friendBal.claimToken) {
            // Invalidate a stale token (issued before the friend registered) rather than return it.
            await Balance.updateOne(
              { _id: friendBal._id },
              { $set: { claimToken: null, claimTokenExpiresAt: null } }
            );
          }
        } else if (
          friendBal.claimToken &&
          (!friendBal.claimTokenExpiresAt ||
            new Date(friendBal.claimTokenExpiresAt).getTime() > Date.now())
        ) {
          friendClaimToken = friendBal.claimToken;
          friendClaimTokenExpiresAt = friendBal.claimTokenExpiresAt
            ? new Date(friendBal.claimTokenExpiresAt)
            : newClaimTokenExpiry();
          if (!friendBal.claimTokenExpiresAt) {
            // Legacy token without expiry: stamp lazily so it keeps working for one TTL.
            await Balance.updateOne(
              { _id: friendBal._id },
              { $set: { claimTokenExpiresAt: friendClaimTokenExpiresAt } }
            );
          }
        } else {
          // No token yet, or the previous one expired: issue a fresh one.
          friendClaimToken = generateToken();
          friendClaimTokenExpiresAt = newClaimTokenExpiry();
          await Balance.updateOne(
            { _id: friendBal._id },
            {
              $set: {
                claimToken: friendClaimToken,
                claimTokenExpiresAt: friendClaimTokenExpiresAt,
              },
            }
          );
        }
      }
    }

    groupLogger.debug("group.direct.reused", {
      groupId,
      meId: meIdStr,
      friendId: friendIdStr,
    });

    return {
      group: maskPendingDirectMember(formatSafeGroup(existing), existing.directPendingAcceptBy, meIdStr),
      groupSecret: existing.groupSecret,
      groupSecretExpiresAt: existing.groupSecretExpiresAt ?? null,
      claimToken: friendClaimToken,
      claimTokenExpiresAt: friendClaimTokenExpiresAt,
      created: false as const,
    };
  };

  const existing = await findExistingDirectGroup();
  if (existing) {
    return syncExistingDirectGroupState(existing);
  }

  const friendClaimToken = issueFriendToken();
  const friendClaimTokenExpiresAt = friendClaimToken ? newClaimTokenExpiry() : null;
  const meClaimToken = meDeviceEntries.length > 0 ? null : generateToken();
  // An already-registered friend has no claim step, so without this they'd be bound into a live
  // ledger (full name, UPI id, real debts) by anyone who merely typed their email, never asked.
  // Already sharing a group is its own proof they know each other: that stays instant, as today.
  const directPendingAcceptBy = friendIsRegistered && !sharesGroup ? friendIdStr : null;

  try {
    const createdResult = await runInTransaction(async (session) => {
      const [newGroup] = await Group.create(
        [
          {
            name: `${me.name} & ${friend.name}`,
            category: "default",
            members: [meIdStr, friendIdStr],
            owner: meIdStr,
            directPairKey: pairKey,
            directPendingAcceptBy,
            groupSecretExpiresAt: newGroupInviteExpiry(),
          },
        ],
        { session }
      );

      await Balance.insertMany(
        [
          {
            person: meIdStr,
            group: newGroup._id,
            amount: 0,
            amountPaise: 0,
            publicKeys: meDeviceEntries,
            claimToken: meClaimToken,
            claimTokenExpiresAt: meClaimToken ? newClaimTokenExpiry() : null,
          },
          {
            person: friendIdStr,
            group: newGroup._id,
            amount: 0,
            amountPaise: 0,
            publicKeys: [],
            claimToken: friendClaimToken,
            claimTokenExpiresAt: friendClaimTokenExpiresAt,
          },
        ],
        { session }
      );

      const rawGroup = formatSafeGroup({
        _id: newGroup._id,
        name: newGroup.name,
        category: newGroup.category,
        owner: newGroup.owner,
        directPairKey: pairKey,
        directPendingAcceptBy,
        members: [
          { _id: me._id ?? meIdStr, name: me.name, ...(me.upiId ? { upiId: me.upiId } : {}) },
          { _id: friend._id ?? friendIdStr, name: friend.name, ...(friend.upiId ? { upiId: friend.upiId } : {}) },
        ],
        createdAt: newGroup.createdAt,
      });

      return {
        group: maskPendingDirectMember(rawGroup, directPendingAcceptBy, meIdStr),
        groupSecret: newGroup.groupSecret,
        groupSecretExpiresAt: newGroup.groupSecretExpiresAt ?? null,
        claimToken: friendClaimToken,
        claimTokenExpiresAt: friendClaimTokenExpiresAt,
        created: true as const,
      };
    });

    notifyQueryInvalidation(
      [meIdStr, friendIdStr],
      [
        ["user", meIdStr, "groups"],
        ["user", friendIdStr, "groups"],
      ]
    );

    if (directPendingAcceptBy) {
      // Best-effort: the friend also learns about it from their own next groups list refresh.
      void sendPushToPerson(friendIdStr, {
        kind: "direct_pending",
        groupId: createdResult.group._id?.toString() ?? "",
      }).catch((err) => {
        groupLogger.warn("group.direct.pending_push_failed", { error: serializeError(err) });
      });
    }

    groupLogger.info("group.direct.created", {
      groupId: createdResult.group._id?.toString(),
      meId: meIdStr,
      friendId: friendIdStr,
      pending: Boolean(directPendingAcceptBy),
    });

    return createdResult;
  } catch (err) {
    if (isDuplicateKeyError(err)) {
      const winner = await findExistingDirectGroup();
      if (winner) {
        groupLogger.debug("group.direct.race_resolved", {
          groupId: winner._id?.toString(),
          meId: meIdStr,
          friendId: friendIdStr,
        });
        return syncExistingDirectGroupState(winner);
      }
    }
    throw err;
  }
}

const loadPendingDirectGroup = async (groupId: string, personId: string) => {
  const group = await Group.findById(groupId)
    .select("directPairKey directPendingAcceptBy directDeclinedAt members")
    .lean();
  if (!group || !group.directPairKey) {
    throw new NotFoundError("Group not found.");
  }
  if (String(group.directPendingAcceptBy ?? "") !== personId) {
    throw new ForbiddenError("Only the invited person can respond to this.");
  }
  if (group.directDeclinedAt) {
    throw new BadRequestError("This was already declined.");
  }
  return group;
};

const notifyDirectResponse = (groupId: string, memberIds: string[]) => {
  notifyQueryInvalidation(memberIds, [
    ["group", groupId, "detail"],
    ...memberIds.map((id) => ["user", id, "groups"]),
  ]);
};

/** The invited person accepts: the ledger becomes fully visible and usable for both sides. */
export async function acceptDirectGroup(groupId: string, personId: string) {
  const group = await loadPendingDirectGroup(groupId, personId);
  await Group.updateOne({ _id: group._id }, { $set: { directPendingAcceptBy: null } });
  const memberIds = (group.members || []).map((m) => m.toString());
  notifyDirectResponse(groupId, memberIds);
  groupLogger.info("group.direct.accepted", { groupId, personId });
  const fresh = await Group.findById(groupId)
    .populate<{ members: MemberDoc[] }>("members", "name upiId email")
    .lean();
  return formatSafeGroup(fresh!);
}

/** The invited person declines: the ledger stays inert forever (same rule as still pending). */
export async function declineDirectGroup(groupId: string, personId: string) {
  const group = await loadPendingDirectGroup(groupId, personId);
  await Group.updateOne({ _id: group._id }, { $set: { directDeclinedAt: new Date() } });
  const memberIds = (group.members || []).map((m) => m.toString());
  notifyDirectResponse(groupId, memberIds);
  groupLogger.info("group.direct.declined", { groupId, personId });
  const fresh = await Group.findById(groupId)
    .populate<{ members: MemberDoc[] }>("members", "name upiId email")
    .lean();
  return formatSafeGroup(fresh!);
}
