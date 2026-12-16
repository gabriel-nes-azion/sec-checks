/*
 * Session isolation rule, kept apart from app.js so tests can pin it down.
 *
 * A page serves exactly one session, identified by sid: a fingerprint of the credential the Function adds to every
 * authenticated /api/auth/* answer (the cookies are HttpOnly, the page cannot see them). The rule:
 *   - first authenticated session with a sid: claim the saved results for it, then load
 *   - the same sid again (kit refresh, another tab echoing the session): nothing to do
 *   - a different sid, a sign-out after a session, or a session without sid after one: restart (forget + reload)
 *   - no sid at all before any session: show the signed-out page (fail closed: no proof of owner, no data)
 * restart is final for the page: every later event is ignored until the reload.
 */
export function createSessionGuard({ currentSid, claim, load, signedOut, restart }) {
  let pageSid = null
  let restarting = false

  function stop() {
    if (restarting) return
    restarting = true
    restart()
  }

  async function onSession(session) {
    if (restarting) return 'ignored'
    if (!session?.authenticated) {
      if (pageSid) return stop(), 'restart'
      signedOut()
      return 'signed-out'
    }
    const sid = await currentSid(session)
    if (restarting) return 'ignored'
    if (!sid) {
      if (pageSid) return stop(), 'restart'
      signedOut()
      return 'signed-out'
    }
    if (pageSid && sid !== pageSid) return stop(), 'restart'
    if (pageSid === sid) return 'same'
    pageSid = sid
    claim(sid)
    await load(session)
    return 'loaded'
  }

  /** The owner sid in storage changed in another tab: this tab's cookies changed too. */
  function onOwnerChange(newOwner) {
    if (pageSid && newOwner !== pageSid) return stop(), 'restart'
    return 'same'
  }

  return {
    onSession,
    onOwnerChange,
    restart: stop,
    get sid() {
      return pageSid
    },
    get restarting() {
      return restarting
    },
  }
}
