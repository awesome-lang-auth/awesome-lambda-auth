package dynamodb

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsddb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	auth "github.com/nik2208/awesome-go-auth"
)

// auth.SessionAuthenticationStore (core v0.20.0): the session step-up's write
// seam. POST <prefix>/2fa/step-up re-proves a second factor on an open session
// and moves its mfa_at; GET <prefix>/2fa/step-up/methods lists the factors it
// may use. Both answer 501 on a session store without this interface, so the
// assertion below is what keeps a drifted signature from being a 501 out of a
// binary that built. See interfaces.go for the convention.
//
// ── why a seam and not UpdateSession ────────────────────────────────────────
//
// A step-up reads the session, checks a code, and writes. A whole-row write of
// the copy it read would put back a refresh hash a concurrent POST /refresh had
// just rotated out — reviving a spent refresh token — or clear the revokedAt a
// concurrent logout had just set. So each method below is one UpdateItem that
// names its own attributes and nothing else, under the condition every other
// session write here carries:
//
//	attribute_exists(#PK) AND attribute_not_exists(#revokedAt)
//
// The item must exist and must carry no revocation, decided in the same atomic
// step as the write, so a revocation or rotation that landed first is never
// undone: refreshHash, gen, expiresAt and the refresh pointers are not on
// either attribute list. The reverse race — a step-up landing between a
// refresh's read and its write-back — is closed on the other side: rotate and
// revoke name their own attributes too, so UpdateSession never rewrites amr,
// mfaAt or stepUpAttempts.
//
// ── the account's session epoch ─────────────────────────────────────────────
//
// A session RevokeSessionsForUser ended carries no revokedAt of its own: the
// revocation is the account's epoch item (session_epoch.go), which the
// condition above cannot see — checking a second item in the same write is a
// ConditionCheck, an action the function's role does not grant (iam_test.go).
// So, as rotate does, each method reads the account's epoch once its write has
// committed, and answers auth.ErrSessionRevoked when the epoch ends the session.
// The write then landed on a session that is already dead at every read, which
// changes nothing anyone can use. Unlike rotate, a failed read fails closed:
// the core mints the stepped-up access token only after RecordSecondFactor
// returns, and checks a code only after RecordStepUpAttempt does, so an error
// here costs a retry and never a token.
var _ auth.SessionAuthenticationStore = (*Store)(nil)

// sessionWriteCondition is the condition both seam writes carry.
const sessionWriteCondition = "attribute_exists(#PK) AND attribute_not_exists(#revokedAt)"

// RecordSecondFactor implements auth.SessionAuthenticationStore: the session
// with sessionID, present and not revoked, has its amr replaced by methods,
// its mfaAt set to at and its stepUpAttempts reset to zero, in one conditional
// UpdateItem:
//
//	SET #amr = :methods, #mfaAt = :at, #stepUpAttempts = :zero, #updatedAt = :now
//	(REMOVE #amr instead of the SET when methods is empty)
//	condition attribute_exists(#PK) AND attribute_not_exists(#revokedAt)
//	ReturnValues ALL_NEW
//
// A missing session is auth.ErrSessionNotFound, a revoked one — by id, by
// logout, by a replay, by the step-up budget or by the account's epoch —
// auth.ErrSessionRevoked. The updated session is returned.
func (s *Store) RecordSecondFactor(ctx context.Context, sessionID string, methods []string, at time.Time) (auth.Session, error) {
	if err := checkID("session id", sessionID); err != nil {
		return auth.Session{}, auth.ErrSessionNotFound
	}
	set := "SET #mfaAt = :at, #stepUpAttempts = :zero, #updatedAt = :now"
	names := exprNames(attrPK, attrRevokedAt, attrAuthMethods, attrMFAAt, attrStepUpAttempts, attrUpdatedAt)
	values := map[string]types.AttributeValue{
		":at":   avS(formatTime(at)),
		":zero": avN(0),
		":now":  avS(formatTime(s.nowUTC())),
	}
	expr := set + " REMOVE #amr"
	if len(methods) > 0 {
		expr = set + ", #amr = :methods"
		values[":methods"] = stringListAV(methods)
	}
	out, err := s.api.UpdateItem(ctx, &awsddb.UpdateItemInput{
		TableName:                           aws.String(s.table),
		Key:                                 key(sessionPK(sessionID), skSession),
		UpdateExpression:                    aws.String(expr),
		ConditionExpression:                 aws.String(sessionWriteCondition),
		ExpressionAttributeNames:            names,
		ExpressionAttributeValues:           values,
		ReturnValues:                        types.ReturnValueAllNew,
		ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
	})
	if err != nil {
		return auth.Session{}, s.classifySessionWriteLoss(ctx, sessionID, "record second factor", err)
	}
	return s.liveAfterWrite(ctx, out.Attributes, "record second factor")
}

// RecordStepUpAttempt implements auth.SessionAuthenticationStore: the session
// with sessionID, present and not revoked, has its stepUpAttempts incremented,
// and when the new count exceeds limit its revokedAt set to at. Two
// conditional UpdateItems, because DynamoDB cannot make one attribute's SET
// depend on the value another's ADD produces:
//
//  1. ADD #stepUpAttempts :one SET #updatedAt = :now
//     condition attribute_exists(#PK) AND attribute_not_exists(#revokedAt)
//     ReturnValues ALL_NEW
//  2. only when the count it returned is past limit:
//     SET #revokedAt = :at, #revokedReason = "step_up_budget", #updatedAt = :at
//     condition attribute_exists(#PK) AND attribute_not_exists(#revokedAt)
//     ReturnValues ALL_NEW
//
// The count is atomic, so concurrent guesses each get a count of their own and
// none past the limit is checked: the core checks a code only when the
// session returned is not revoked. Between the two writes the session holds a
// count past the limit and no revocation; whatever lands there — a refresh, a
// step-up's RecordSecondFactor — changes nothing the second write needs, and
// the step-up that took the count there checks no code whatever its outcome.
// A second write that fails leaves the count past the limit, so the next
// attempt goes past it again and revokes then. A second write that loses to a
// revocation is the revocation it wanted: auth.ErrSessionRevoked.
//
// A missing session is auth.ErrSessionNotFound, a revoked one
// auth.ErrSessionRevoked; the updated session is returned, with RevokedAt set
// when this attempt ended it.
func (s *Store) RecordStepUpAttempt(ctx context.Context, sessionID string, limit int, at time.Time) (auth.Session, error) {
	if err := checkID("session id", sessionID); err != nil {
		return auth.Session{}, auth.ErrSessionNotFound
	}
	out, err := s.api.UpdateItem(ctx, &awsddb.UpdateItemInput{
		TableName:                aws.String(s.table),
		Key:                      key(sessionPK(sessionID), skSession),
		UpdateExpression:         aws.String("SET #updatedAt = :now ADD #stepUpAttempts :one"),
		ConditionExpression:      aws.String(sessionWriteCondition),
		ExpressionAttributeNames: exprNames(attrPK, attrRevokedAt, attrStepUpAttempts, attrUpdatedAt),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":now": avS(formatTime(s.nowUTC())),
			":one": avN(1),
		},
		ReturnValues:                        types.ReturnValueAllNew,
		ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
	})
	if err != nil {
		return auth.Session{}, s.classifySessionWriteLoss(ctx, sessionID, "count step-up attempt", err)
	}
	sess, err := s.liveAfterWrite(ctx, out.Attributes, "count step-up attempt")
	if err != nil || sess.StepUpAttempts <= limit {
		return sess, err
	}

	revoked, err := s.api.UpdateItem(ctx, &awsddb.UpdateItemInput{
		TableName:                aws.String(s.table),
		Key:                      key(sessionPK(sessionID), skSession),
		UpdateExpression:         aws.String("SET #revokedAt = :at, #revokedReason = :reason, #updatedAt = :at"),
		ConditionExpression:      aws.String(sessionWriteCondition),
		ExpressionAttributeNames: exprNames(attrPK, attrRevokedAt, attrRevokedReason, attrUpdatedAt),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":at":     avS(formatTime(at)),
			":reason": avS(reasonStepUpBudget),
		},
		ReturnValues:                        types.ReturnValueAllNew,
		ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
	})
	if err != nil {
		return auth.Session{}, s.classifySessionWriteLoss(ctx, sessionID, "revoke past the step-up budget", err)
	}
	return sessionFromItem(revoked.Attributes)
}

// classifySessionWriteLoss turns a failed seam write into the core's answer.
// A refused condition is a missing item or a revoked one: the pre-image
// DynamoDB attaches tells them apart, and when it attached none the item is
// read once — after the write was refused, so not the read-then-write this
// store avoids — as classifyRotationLoss does. Any other failure is wrapped.
func (s *Store) classifySessionWriteLoss(ctx context.Context, sessionID, op string, err error) error {
	if !isConditionFailed(err) {
		return wrap(op, err)
	}
	preImage, _ := conditionFailedItem(err)
	if len(preImage) == 0 {
		m, err := s.getSessionItem(ctx, sessionID)
		if err != nil {
			return err // auth.ErrSessionNotFound, or the read's own failure
		}
		preImage = m
	}
	if getS(preImage, attrRevokedAt) != "" {
		return auth.ErrSessionRevoked
	}
	// The condition names only the item's existence and its revocation, so an
	// item that exists unrevoked after the refusal was revoked and is not now —
	// which nothing in this store does — or is a hand-edited row. Report it.
	return wrap(op, errors.New("dynamodb: session write refused with the session present and not revoked"))
}

// liveAfterWrite decodes the item a seam write returned and holds it to the
// account's session epoch, failing closed (see the file comment). A session
// the epoch ended is auth.ErrSessionRevoked.
func (s *Store) liveAfterWrite(ctx context.Context, m map[string]types.AttributeValue, op string) (auth.Session, error) {
	sess, err := sessionFromItem(m)
	if err != nil {
		return auth.Session{}, err
	}
	epoch, err := s.readSessionEpoch(ctx, sess.TenantID, sess.UserID)
	if err != nil {
		return auth.Session{}, wrap(op, err)
	}
	if epoch.ends(getN(m, attrEpoch)) {
		return auth.Session{}, auth.ErrSessionRevoked
	}
	return sess, nil
}
