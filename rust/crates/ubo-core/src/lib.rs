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

//! Browser-independent filtering logic, ported from uBlock Origin's `src/js`.

pub mod arglist;
pub mod biditrie;
pub mod css;
pub mod dnr;
pub mod ext;
pub mod hntrie;
pub mod js;
pub mod jsonpath;
pub mod list;
pub mod lz4;
pub mod psl;
pub mod punycode;
pub mod regex;
pub mod regex_analyzer;
pub mod reverse;
pub mod rules;
pub mod sfp;
pub mod snfe;
pub mod uri;
