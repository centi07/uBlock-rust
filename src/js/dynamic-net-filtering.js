/*******************************************************************************

    uBlock Origin - a comprehensive, efficient content blocker
    Copyright (C) 2014-present Raymond Hill

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see {http://www.gnu.org/licenses/}.

    Home: https://github.com/gorhill/uBlock
*/

// The rules are implemented in Rust, see `rust/crates/ubo-core/src/rules`.
// Until the module is ready, there are no rules.

import { HostRules, wasmReady } from './wasm-loader.js';
import { domainFromHostname } from './uri-utils.js';

/******************************************************************************/

class DynamicHostRuleFiltering {
    #rules;

    // To be used only by other modules backed by Rust
    get rules() {
        if ( this.#rules === undefined && wasmReady ) {
            this.#rules = new HostRules(domainFromHostname);
        }
        return this.#rules;
    }

    // Whether rules were modified
    get changed() {
        return this.rules?.changed ?? false;
    }

    set changed(state) {
        if ( this.rules === undefined ) { return; }
        this.rules.changed = state;
    }

    // Result of the last evaluation:
    // 0 = no rule, 1 = block, 2 = allow, 3 = noop
    get r() {
        return this.rules?.r ?? 0;
    }

    reset() {
        this.rules?.reset();
    }

    assign(other) {
        this.rules?.assign(other.rules);
    }

    // `desHostnames` is an object whose keys are the hostnames
    copyRules(from, srcHostname, desHostnames) {
        return this.rules?.copyRules(
            from.rules,
            srcHostname,
            hostnamesFromObject(desHostnames)
        ) ?? false;
    }

    hasSameRules(other, srcHostname, desHostnames) {
        return this.rules?.hasSameRules(
            other.rules,
            srcHostname,
            hostnamesFromObject(desHostnames)
        ) ?? true;
    }

    setCell(srcHostname, desHostname, type, state) {
        return this.rules?.setCell(srcHostname, desHostname, type, state) ?? false;
    }

    unsetCell(srcHostname, desHostname, type) {
        return this.rules?.unsetCell(srcHostname, desHostname, type) ?? false;
    }

    evaluateCell(srcHostname, desHostname, type) {
        return this.rules?.evaluateCell(srcHostname, desHostname, type) ?? 0;
    }

    evaluateCellZY(srcHostname, desHostname, type) {
        return this.rules?.evaluateCellZY(srcHostname, desHostname, type) ?? 0;
    }

    lookupRuleData(src, des, type) {
        const r = this.evaluateCellZY(src, des, type);
        if ( r === 0 ) { return; }
        return `${this.rules.lastRule()} ${r}`;
    }

    toLogData() {
        const { r } = this;
        if ( r === 0 ) { return; }
        return {
            source: 'dynamicHost',
            result: r,
            raw: `${this.rules.lastRule()} ${this.rules.lastAction()}`,
        };
    }

    toArray() {
        return this.rules?.toArray() ?? [];
    }

    toString() {
        return this.toArray().join('\n');
    }

    fromString(text, append) {
        if ( append !== true ) { this.reset(); }
        this.rules?.addFromText(text);
    }

    // Return false if this is not a hostname-based rule
    addFromRuleParts(parts) {
        return this.rules?.add(parts) ?? false;
    }

    removeFromRuleParts(parts) {
        return this.rules?.remove(parts) ?? false;
    }

    // Hostnames for which all is allowed on their own pages
    export1stPartyRules() {
        return this.rules?.firstPartyAllowed() ?? [];
    }
}

/******************************************************************************/

function hostnamesFromObject(o) {
    const out = [];
    for ( const hn in o ) {
        out.push(hn);
    }
    return out;
}

/******************************************************************************/

export default DynamicHostRuleFiltering;

/******************************************************************************/
