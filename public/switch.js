import { el } from './ui.js'

const BASE = '/api/switch-account'
const TYPE_LABELS = { clients: 'Clients', groups: 'Groups', resellers: 'Resellers', brands: 'Brands' }
const SINGULAR = { clients: 'client', groups: 'group', resellers: 'reseller', brands: 'brand' }
const SEARCH_DEBOUNCE_MS = 300

async function call(path, init = {}) {
  const response = await fetch(BASE + path, { credentials: 'same-origin', ...init, headers: { Accept: 'application/json', ...init.headers } })
  const body = await response.json().catch(() => null)
  if (response.status === 401) AzionCommunity.refreshSession()
  if (!response.ok) throw new Error(body?.message || `Switch account returned ${response.status}`)
  return body
}

/** { available, types, current, reason? }. Never throws: a failure means switching stays unavailable. */
export function switchStatus() {
  return call('/status').catch(() => ({ available: false, types: [], current: null, reason: 'console_unavailable' }))
}

/** True when there is a next page: count when the API reports it, a full page otherwise. */
export function hasNextPage({ count, page, pageSize, results }) {
  return count != null ? page * pageSize < count : results.length === pageSize
}

/**
 * Opens the account picker. status is the last /status answer ({ types, current }). onSwitched runs after the session
 * moved to the chosen account.
 *
 * "This account" walks the hierarchy: the current account, the accounts nested under it, and "Up to parent".
 * "All accounts" is the Console list of everything the user can reach, by type, with search.
 */
export function openSwitchDialog({ status, onSwitched, intro } = {}) {
  const types = (status?.types || []).filter((t) => TYPE_LABELS[t])
  const current = status?.current || null
  const state = { tab: 'nested', type: types[0] || 'clients', q: '', page: 1, token: 0, busy: false }

  const list = el('div', { class: 'switch-list', role: 'listbox', 'aria-label': 'Accounts' })
  const pager = el('div', { class: 'azc-row switch-pager' })
  const search = el('input', { class: 'azc-input', id: 'switch-search', type: 'search', autocomplete: 'off', maxlength: '100' })
  const type = el('select', { class: 'azc-select', id: 'switch-type' }, types.map((value) => el('option', { value, text: TYPE_LABELS[value] })))
  const filters = el('div', { class: 'azc-row switch-filters', hidden: true }, [
    el('div', { class: 'azc-field' }, [el('label', { class: 'azc-label', for: 'switch-type', text: 'Account type' }), type]),
    el('div', { class: 'azc-field switch-search' }, [el('label', { class: 'azc-label', for: 'switch-search', text: 'Search by name or client ID' }), search]),
  ])
  const tabNested = el('button', { class: 'azc-tab', type: 'button', role: 'tab', id: 'switch-tab-nested', 'aria-selected': 'true', text: 'This account' })
  const tabAll = el('button', { class: 'azc-tab', type: 'button', role: 'tab', id: 'switch-tab-all', 'aria-selected': 'false', text: 'All accounts', disabled: !types.length })

  const up = current?.parentId
    ? el('button', { class: 'azc-btn azc-btn--outlined azc-btn--small', type: 'button', text: 'Up to parent account' })
    : null
  up?.addEventListener('click', () => choose({ id: current.parentId, name: 'the parent account' }, up))

  const dialog = el('dialog', { class: 'azc-dialog azc-dialog--wide', 'aria-labelledby': 'switch-title' }, [
    el('div', { class: 'azc-dialog__header' }, [
      el('h2', { id: 'switch-title', text: 'Switch account' }),
      el('button', { class: 'azc-close', type: 'button', 'aria-label': 'Close', text: '×', onClick: () => dialog.close() }),
    ]),
    el('div', { class: 'azc-dialog__body azc-stack' }, [
      intro ? el('p', { class: 'switch-intro', text: intro }) : null,
      el('div', { class: 'azc-row switch-current' }, [
        el('div', { class: 'azc-stack switch-row__text' }, [
          el('span', { class: 'azc-meta', text: 'Current account' }),
          el('span', { class: 'switch-row__name', text: current ? current.name : 'Unknown' }),
          current ? el('span', { class: 'azc-meta azc-mono', text: describe(current) }) : null,
        ]),
        up,
      ]),
      el('div', { class: 'azc-tabs', role: 'tablist' }, [tabNested, tabAll]),
      filters,
      list,
      pager,
      el('p', { class: 'azc-meta', text: 'Scans and saved results follow the account you switch to.' }),
    ]),
  ])

  function describe(account) {
    const kind = SINGULAR[account.type] || 'account'
    return account.clientId ? `${kind} · Client ID ${account.clientId} · #${account.id}` : `${kind} · #${account.id}`
  }

  function message(text) {
    list.replaceChildren(el('p', { class: 'azc-meta', text }))
  }

  function setTab(tab) {
    state.tab = tab
    state.page = 1
    tabNested.setAttribute('aria-selected', String(tab === 'nested'))
    tabAll.setAttribute('aria-selected', String(tab === 'all'))
    filters.hidden = tab !== 'all'
    load()
    if (tab === 'all') search.focus()
  }

  async function load() {
    const token = ++state.token
    list.replaceChildren(el('span', { class: 'azc-spinner', 'aria-label': 'Loading accounts' }))
    pager.replaceChildren()
    const path =
      state.tab === 'nested'
        ? `/nested?${new URLSearchParams({ page: String(state.page) })}`
        : `/accounts?${new URLSearchParams({ type: state.type, q: state.q, page: String(state.page) })}`
    try {
      const answer = await call(path)
      if (token !== state.token) return
      if (!answer.results.length) {
        if (state.tab === 'nested') return message('No account is nested under the current account. Use "All accounts" or "Up to parent account".')
        return message(state.q ? 'No account matches this search.' : 'No account of this type.')
      }
      list.replaceChildren(...answer.results.map(row))
      pager.replaceChildren(
        el('button', { class: 'azc-btn azc-btn--outlined azc-btn--small', type: 'button', text: 'Previous', disabled: state.page <= 1, onClick: () => ((state.page -= 1), load()) }),
        el('span', { class: 'azc-meta', text: answer.count != null ? `Page ${state.page} · ${answer.count} accounts` : `Page ${state.page}` }),
        el('button', { class: 'azc-btn azc-btn--outlined azc-btn--small', type: 'button', text: 'Next', disabled: !hasNextPage(answer), onClick: () => ((state.page += 1), load()) }),
      )
    } catch (error) {
      if (token === state.token) message(`Could not load accounts: ${error.message}`)
    }
  }

  function row(account) {
    const isCurrent = current && account.id === current.id
    const enter = el('button', { class: 'azc-btn azc-btn--primary azc-btn--small', type: 'button', text: isCurrent ? 'Current' : 'Enter', disabled: isCurrent })
    enter.addEventListener('click', () => choose(account, enter))
    return el('div', { class: 'switch-row', role: 'option', 'aria-selected': String(Boolean(isCurrent)) }, [
      el('div', { class: 'azc-stack switch-row__text' }, [
        el('span', { class: 'switch-row__name', text: account.name }),
        el('span', { class: 'azc-meta azc-mono', text: describe(account) }),
      ]),
      enter,
    ])
  }

  async function choose(account, buttonEl) {
    if (state.busy) return
    state.busy = true
    buttonEl.classList.add('is-loading')
    try {
      await call('/switch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: account.id }) })
      dialog.close()
      AzionCommunity.toast(`Switched to ${account.name}.`, { severity: 'success' })
      onSwitched?.(account)
    } catch (error) {
      AzionCommunity.toast(error.message, { severity: 'danger' })
    } finally {
      state.busy = false
      buttonEl.classList.remove('is-loading')
    }
  }

  let timer = null
  search.addEventListener('input', () => {
    clearTimeout(timer)
    timer = setTimeout(() => ((state.q = search.value.trim()), (state.page = 1), load()), SEARCH_DEBOUNCE_MS)
  })
  type.addEventListener('change', () => ((state.type = type.value), (state.page = 1), load()))
  tabNested.addEventListener('click', () => setTab('nested'))
  tabAll.addEventListener('click', () => setTab('all'))
  dialog.addEventListener('close', () => {
    clearTimeout(timer)
    state.token += 1
    dialog.remove()
  })

  document.body.append(dialog)
  dialog.showModal()
  tabNested.focus()
  load()
}
