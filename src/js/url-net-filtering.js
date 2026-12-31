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

/*******************************************************************************

    The purpose of log filtering is to create ad hoc filtering rules, to
    diagnose and assist in the creation of custom filters.

    The rules are implemented in Rust, see `rust/crates/ubo-core/src/rules`.
    Until the module is ready, there are no rules.

*******************************************************************************/

import { UrlRules, wasmReady } from './wasm-loader.js';

/******************************************************************************/

class DynamicURLRuleFiltering {
    #rules;

    // To be used only by other modules backed by Rust
    get rules() {
        if ( this.#rules === undefined && wasmReady ) {
            this.#rules = new UrlRules();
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

    // Details of the rule found by the last evaluation

    get context() {
        return this.rules?.context ?? '';
    }

    get url() {
        return this.rules?.url ?? '';
    }

    get type() {
        return this.rules?.type ?? '';
    }

    reset() {
        this.rules?.reset();
    }

    assign(other) {
        this.rules?.assign(other.rules);
    }

    setRule(srcHostname, url, type, action) {
        return this.rules?.setRule(srcHostname, url, type, action) ?? false;
    }

    evaluateZ(context, target, type) {
        return this.rules?.evaluateZ(context, target, type) ?? 0;
    }

    toLogData() {
        const { r } = this;
        if ( r === 0 ) { return; }
        const { context, url, type } = this;
        const action = ` ${this.rules.lastAction()}`;
        return {
            source: 'dynamicUrl',
            result: r,
            rule: [ context, url, type, action ],
            raw: `${context} ${url} ${type} ${action}`,
        };
    }

    copyRules(other, context, urls, type) {
        return this.rules?.copyRules(other.rules, context, urls, type) ?? false;
    }

    toArray() {
        return this.rules?.toArray() ?? [];
    }

    toString() {
        return this.toArray().sort().join('\n');
    }

    fromString(text) {
        this.reset();
        this.rules?.addFromText(text);
    }

    // Return false if this is not a URL-based rule
    addFromRuleParts(parts) {
        return this.rules?.add(parts) ?? false;
    }

    removeFromRuleParts(parts) {
        return this.rules?.remove(parts) ?? false;
    }
}

/******************************************************************************/

export default DynamicURLRuleFiltering;

/******************************************************************************/
