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

// The switches are implemented in Rust, see `rust/crates/ubo-core/src/rules`.
// Until the module is ready, all switches are in their default state.

import { SwitchRules, wasmReady } from './wasm-loader.js';

/******************************************************************************/

class DynamicSwitchRuleFiltering {
    #rules;

    get #handle() {
        if ( this.#rules === undefined && wasmReady ) {
            this.#rules = new SwitchRules();
        }
        return this.#rules;
    }

    // Whether switches were modified
    get changed() {
        return this.#handle?.changed ?? true;
    }

    set changed(state) {
        if ( this.#handle === undefined ) { return; }
        this.#handle.changed = state;
    }

    // Result of the last evaluation, see evaluate()
    get r() {
        return this.#handle?.r ?? 0;
    }

    // Name of the last switch evaluated
    get n() {
        return this.#handle?.n ?? '';
    }

    // Hostname from which the last result originates
    get z() {
        return this.#handle?.z ?? '';
    }

    reset() {
        this.#handle?.reset();
    }

    assign(from) {
        this.#handle?.assign(from.#handle);
    }

    copyRules(from, srcHostname) {
        return this.#handle?.copyRules(from.#handle, srcHostname) ?? false;
    }

    hasSameRules(other, srcHostname) {
        return this.#handle?.hasSameRules(other.#handle, srcHostname) ?? true;
    }

    toggle(switchName, hostname, newVal) {
        return this.#handle?.toggle(switchName, hostname, newVal) ?? false;
    }

    // The switch is flipped if there is no new state. With `deep`, all
    // descendants will inherit the new state.
    toggleZ(switchName, hostname, deep, newState) {
        return this.#handle?.toggleZ(
            switchName,
            hostname,
            deep === true,
            newState
        ) ?? false;
    }

    // 0 = inherit from broader scope, up to default state
    // 1 = non-default state
    // 2 = forced default state (to override a broader non-default state)
    evaluate(switchName, hostname) {
        return this.#handle?.evaluate(switchName, hostname) ?? 0;
    }

    evaluateZ(switchName, hostname) {
        return this.#handle?.evaluateZ(switchName, hostname) ?? false;
    }

    toLogData() {
        return {
            source: 'switch',
            result: this.r,
            raw: `${this.n}: ${this.z} true`
        };
    }

    toArray() {
        return this.#handle?.toArray() ?? [];
    }

    toString() {
        return this.toArray().join('\n');
    }

    fromString(text, append) {
        if ( append !== true ) { this.reset(); }
        this.#handle?.addFromText(text);
    }

    // Return false if this is not a switch
    addFromRuleParts(parts) {
        return this.#handle?.add(parts) ?? false;
    }

    removeFromRuleParts(parts) {
        return this.#handle?.remove(parts) ?? false;
    }
}

/******************************************************************************/

export default DynamicSwitchRuleFiltering;

/******************************************************************************/
