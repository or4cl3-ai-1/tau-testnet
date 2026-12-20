// Rules on an account: render getactiverules / checkruleeffect output.
//
// Pure string rendering, no DOM and no socket: app.js owns the
// WebSocket and hands the parsed `data` object here. Loaded as a
// classic script in the browser (window.TauActiveRules) and required
// directly by the node-side wording tests.
//
// Wording contract (mirrors active_rules_projection.wallet_view):
// a rule is only ever described as enforced as written, enforced in
// part, present in the running spec, kept inside a guarded
// alternative, or unproven/unknown. Non-implication of the whole
// formula, absence of the exact text, an unreadable running spec, or
// any unrecognized server value renders as unknown -- never as a
// negative verdict. That negative word requires a step-level
// witness, which this read surface does not serve, so this file
// cannot produce it: server-supplied wording that asserts it is
// dropped and replaced with the client-side unknown wording.
(function (global) {
    'use strict';

    var BANNED = /\binactive\b|\bnot\s+enforced\b|\bunenforced\b/i;

    function escapeHtml(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    // Server wording is shown only when it stays inside the contract;
    // anything asserting a negative verdict is replaced wholesale.
    function safeWording(text, fallback) {
        if (typeof text !== 'string' || !text.trim()) return fallback;
        if (BANNED.test(text)) return fallback;
        return text;
    }

    var UNKNOWN_WORDING =
        'This rule landed and was accepted; whether it still binds ' +
        'is unproven. Unknown is not absent.';

    // One unit -> {key, label, wording}. `enforced` is the server's
    // three-valued verdict when implication was asked; without it
    // (presence-only read) the label comes from exact presence /
    // kept-inside, and anything else is unknown.
    function verdictFor(unit) {
        var u = unit || {};
        if (u.enforced === 'yes') {
            return {
                key: 'yes',
                label: 'Enforced as written',
                wording: safeWording(u.wording,
                    "The engine's running spec implies this rule as " +
                    'sent; it is enforced as written.'),
            };
        }
        if (u.enforced === 'in_part') {
            return {
                key: 'in_part',
                label: 'Enforced in part',
                wording: safeWording(u.wording,
                    'Part of what this rule asked still holds in the ' +
                    'running spec; the whole rule as sent is not ' +
                    'implied. Whether the rest still binds is ' +
                    'unproven.'),
            };
        }
        if (u.enforced === 'unknown' || u.enforced != null) {
            // 'unknown', and defensively any other value a server
            // might send (including a negative this surface must
            // never serve): unproven, with the reason named when
            // the server gave one that stays in contract.
            var wording = UNKNOWN_WORDING;
            if (u.exact_text_present === null) {
                wording = 'This rule landed and was accepted; the ' +
                    'running spec could not be read, so its present ' +
                    'scope is unknown -- not absent.';
            } else if (Array.isArray(u.kept_inside) &&
                       u.kept_inside.length) {
                wording = 'This rule\'s scope is kept inside a ' +
                    'guarded alternative the engine runs; which ' +
                    'branch binds a given payment is unproven.';
            } else if (u.exact_text_present === true) {
                wording = 'This rule\'s exact text is in the ' +
                    'engine\'s running spec. Presence alone does ' +
                    'not prove it changes every payment.';
            }
            return {
                key: 'unknown',
                label: 'Effect unknown',
                wording: safeWording(u.wording, wording),
            };
        }
        // Presence-only read: no implication verdict was asked for.
        if (u.exact_text_present === true) {
            return {
                key: 'present',
                label: 'In the running spec',
                wording: safeWording(u.wording,
                    'This rule\'s exact text is in the engine\'s ' +
                    'running spec. Presence alone does not prove ' +
                    'it changes every payment. Ask for the effect ' +
                    'check to test implication.'),
            };
        }
        if (Array.isArray(u.kept_inside) && u.kept_inside.length) {
            return {
                key: 'kept_inside',
                label: 'Kept inside a guarded alternative',
                wording: safeWording(u.wording,
                    'This rule\'s scope is kept inside a guarded ' +
                    'alternative the engine runs; which branch ' +
                    'binds a given payment is unproven.'),
            };
        }
        if (u.exact_text_present === null) {
            return {
                key: 'unknown',
                label: 'Effect unknown',
                wording: 'This rule landed and was accepted; the ' +
                    'running spec could not be read, so its present ' +
                    'scope is unknown -- not absent.',
            };
        }
        return {
            key: 'unknown',
            label: 'Effect unknown',
            wording: safeWording(u.wording,
                'This rule landed and was accepted; its exact text ' +
                'is not a top-level part of the running spec, and ' +
                'whether it still binds is unproven.'),
        };
    }

    // The account rides a line-based command channel, so it must be
    // one bare token: no whitespace or control characters that could
    // smuggle a second command onto the socket.
    function commandFor(account, implication) {
        var acct = String(account == null ? '' : account).trim();
        if (!/^[A-Za-z0-9_:\-]{1,256}$/.test(acct)) return null;
        return implication
            ? 'checkruleeffect ' + acct
            : 'getactiverules ' + acct;
    }

    function shortId(id) {
        var s = String(id == null ? '' : id);
        return s.length > 16 ? s.slice(0, 16) + '…' : s;
    }

    function ruleRow(unit) {
        var v = verdictFor(unit);
        var meta = [];
        if (unit.effect) meta.push('presence: ' + unit.effect);
        if (unit.implied === true) meta.push('implied: yes');
        if (unit.implied === false) meta.push('implied: no (whole rule)');
        if (unit.implied === null && unit.enforced != null) {
            meta.push('implied: unknown');
        }
        if (unit.exact_text_present === true) {
            meta.push('exact text in running spec');
        } else if (unit.exact_text_present === false) {
            meta.push('exact text not top-level in running spec');
        } else if (unit.exact_text_present === null) {
            meta.push('running spec unreadable');
        }
        if (Array.isArray(unit.kept_inside) && unit.kept_inside.length) {
            meta.push('kept inside ' + unit.kept_inside.length +
                      ' guarded alternative(s)');
        }
        if (unit.mixed) {
            meta.push('same text sent by ' +
                      (unit.owners || []).length + ' accounts');
        }
        var html = '<div class="ar-rule ar-' + v.key + '">' +
            '<div class="ar-rule-head">' +
            '<span class="ar-badge ar-badge-' + v.key + '">' +
            escapeHtml(v.label) + '</span>' +
            '<span class="ar-unit" title="' +
            escapeHtml(unit.unit_id || '') + '">' +
            escapeHtml(shortId(unit.unit_id)) + '</span></div>';
        if (unit.rule_text) {
            html += '<code class="ar-text">' +
                escapeHtml(unit.rule_text) + '</code>';
        }
        html += '<p class="ar-wording">' + escapeHtml(v.wording) +
            '</p>';
        if (meta.length) {
            html += '<p class="ar-meta">' +
                escapeHtml(meta.join(' · ')) + '</p>';
        }
        if (unit.implied_reason) {
            html += '<p class="ar-meta">' +
                escapeHtml(safeWording(unit.implied_reason, '')) +
                '</p>';
        }
        return html + '</div>';
    }

    function renderActiveRules(data) {
        var d = (data && typeof data === 'object') ? data : {};
        var status = d.status || 'unknown';
        if (status !== 'complete' && status !== 'anchor_incomplete') {
            // A refusal is labelled, never rendered as an empty
            // rule list: no rows, no verdicts, no absence implied.
            return '<div class="ar-refusal">' +
                '<strong>No rule view served</strong> (' +
                escapeHtml(status) + ').' +
                (d.detail
                    ? ' ' + escapeHtml(safeWording(d.detail, ''))
                    : '') +
                '<p class="ar-wording">The node refused this read ' +
                'rather than serving a partial one. That says ' +
                'nothing about which rules bind this account.</p>' +
                '</div>';
        }

        var units = Array.isArray(d.units) ? d.units : [];
        var byId = {};
        units.forEach(function (u) { byId[u.unit_id] = u; });
        var wallet = (d.wallet && typeof d.wallet === 'object')
            ? d.wallet : null;
        var account = wallet ? wallet.account : null;

        var html = '<div class="ar-head">';
        html += '<span>Head ' +
            escapeHtml(d.head_number == null ? '?' : d.head_number) +
            '</span>';
        if (d.attribution) {
            html += '<span>attribution: ' +
                escapeHtml(d.attribution) + '</span>';
        }
        if (status === 'anchor_incomplete') {
            html += '<span>anchor incomplete: some rule outcomes ' +
                'are unanchored</span>';
        }
        var spec = d.running_spec || {};
        html += spec.available
            ? '<span>running spec read from the engine</span>'
            : '<span>running spec could not be read -- present ' +
              'scope unknown, not absent</span>';
        html += '</div>';

        // Rules on the account: the wallet view names the rules it
        // sent; join back to the unit rows for text and verdicts.
        var sentIds = null;
        if (wallet && wallet.as_sender &&
                Array.isArray(wallet.as_sender.rules_sent)) {
            sentIds = wallet.as_sender.rules_sent.map(
                function (r) { return r.unit_id; });
        }
        var rows = sentIds
            ? sentIds.map(function (id) { return byId[id]; })
                .filter(Boolean)
            : units;
        // Wallet rows carry the server wording; merge it onto the
        // unit so verdictFor can apply the wording guard.
        if (wallet && wallet.as_sender &&
                Array.isArray(wallet.as_sender.rules_sent)) {
            var wordingById = {};
            wallet.as_sender.rules_sent.forEach(function (r) {
                wordingById[r.unit_id] = r.wording;
            });
            rows = rows.map(function (u) {
                var copy = Object.assign({}, u);
                if (wordingById[u.unit_id]) {
                    copy.wording = wordingById[u.unit_id];
                }
                return copy;
            });
        }

        html += '<h3>Rules on this account' +
            (account ? ' <span class="ar-account">' +
                escapeHtml(shortId(account)) + '</span>' : '') +
            '</h3>';
        if (!rows.length) {
            html += '<p class="ar-wording">No rules sent by this ' +
                'account were derived from the canonical chain. ' +
                'That does not prove no rule constrains a payment ' +
                'from or to this account.</p>';
        } else {
            html += rows.map(ruleRow).join('');
        }

        if (wallet) {
            var sender = wallet.as_sender || {};
            var receiver = wallet.as_receiver || {};
            html += '<div class="ar-sides"><div class="ar-side">' +
                '<h3>When you send</h3><p class="ar-wording">' +
                escapeHtml(safeWording(sender.policy_wording,
                    'Your registered policy parts judge payments ' +
                    'you send; every part must allow.')) + '</p>';
            (sender.policy_parts || []).forEach(function (p) {
                html += '<div class="ar-part">Part ' +
                    escapeHtml(p.part) +
                    (p.body ? ': <code class="ar-text">' +
                        escapeHtml(p.body) + '</code>' : '') +
                    '</div>';
            });
            html += '</div><div class="ar-side">' +
                '<h3>When you receive</h3><p class="ar-wording">' +
                escapeHtml(safeWording(receiver.wording,
                    'Payments to you are judged by the sender\'s ' +
                    'policy parts, not yours.')) + '</p>';
            (receiver.guarded_units || []).forEach(function (g) {
                html += '<div class="ar-part"><code class="ar-text">' +
                    escapeHtml(g.text || '') + '</code>' +
                    '<p class="ar-wording">' +
                    escapeHtml(safeWording(g.wording,
                        'A rule in the running spec is guarded on ' +
                        'this account.')) + '</p></div>';
            });
            html += '</div></div>';
        }

        if (Array.isArray(d.current_units) && d.current_units.length) {
            var unmatched = Array.isArray(d.unmatched_current_units)
                ? d.unmatched_current_units.length : 0;
            html += '<p class="ar-meta">Running spec: ' +
                d.current_units.length + ' current unit(s)' +
                (unmatched
                    ? ', ' + unmatched + ' matching no sent rule ' +
                      '(owner unknown, none invented)'
                    : '') + '.</p>';
        }
        html += '<p class="ar-meta">Calling a rule dead requires ' +
            'a step-level witness. Absence, an unreadable spec, or ' +
            'non-implication of the whole rule renders here as ' +
            'unknown.</p>';
        return html;
    }

    var api = {
        escapeHtml: escapeHtml,
        safeWording: safeWording,
        verdictFor: verdictFor,
        commandFor: commandFor,
        renderActiveRules: renderActiveRules,
    };
    global.TauActiveRules = api;
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    }
})(typeof window !== 'undefined' ? window : globalThis);
