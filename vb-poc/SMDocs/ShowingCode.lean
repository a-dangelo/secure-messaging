/-
Copyright (c) 2026 BAIF. All rights reserved.
Released under Apache 2.0 license as described in the file LICENSE.
-/

import VersoManual
import VersoBlueprint
import Verso.Code.External
import SMDocs.LeanSource

/-!
# Capability stub: showing a definition's body

A side-by-side catalogue of the two ways to display a Lean definition's *body* in the
docs, so the trade-off is visible at a glance. (Signatures and statements are already
covered by the `(lean := …)` panel and the `#check` / `#print` LSP-hover blocks on the
CKA-from-Diffie-Hellman page; this page is specifically about showing the *value* body.)
-/

open Verso.Genre Manual
open Informal
open Verso.Code.External

set_option doc.verso true

-- The `anchor` block re-highlights real source via SubVerso. `verso.exampleProject` is
-- resolved relative to the process working directory, which for the editor LSP is the
-- doc-package root (`vb-poc`); hence ".". Crucially, that vb-poc workspace requires the
-- `SecureMessaging` library by path, so SubVerso's `:highlighted` facet (pulled in via
-- versoBlueprint) covers the REAL crypto modules too — we highlight live library source
-- with no subverso dependency added to the main project. The exampleModule is therefore a
-- real `SecureMessaging` module, and the render must run from `vb-poc/` (see Main.lean /
-- docs CI).
set_option verso.exampleProject "."
set_option verso.exampleModule "SecureMessaging.CKA.FromDDH.Construction"

#doc (Manual) "Showing source code" =>
%%%
tag := "showing_code"
%%%

Two techniques can show a declaration's actual *body* (not just its signature), and both
stay in sync with the library. They make opposite trade-offs on cost versus richness, shown
here on the *same real declaration* — `send`, the sender algorithm of the Diffie-Hellman CKA,
taken straight from `SecureMessaging.CKA.FromDDH.Construction`.

# By-name source block — no markers, no extra build

The `send` source below is pulled from the live environment _by declaration name_ (via its
source range), at doc-build time. There are no `-- ANCHOR` markers in the library source and
no SubVerso highlighting step, and it cannot drift from the real code: rename or move the
declaration and this page stops building. The cost is that it renders as _plain text_, with
no syntax highlighting and no LSP hover.

:::leanSourceSend
:::

Because it is so cheap — just a source-range read — the same block scales to a large
definition at no extra cost. Here is the whole flagship construction, `ddhCKA`, shown by name:

:::leanSourceDdhCka
:::

# Anchored source — highlighted, with LSP hover

The _same_ `send` declaration, shown via an `anchor` block. SubVerso re-highlights the real
library source, so it has full _syntax highlighting_ and _LSP hover_ (point at a name to read
its type). This reaches the real crypto module because the documentation package requires the
`SecureMessaging` library by path, so SubVerso's highlighting facet — pulled in for the docs —
covers the library without adding any dependency to the main project.

The cost is twofold. It needs `-- ANCHOR` / `-- ANCHOR_END` markers bracketing the region in
the _library_ source — the two comment lines now wrapping `send` in `Construction.lean` — and
a SubVerso extraction step at build time (a `lake build …:highlighted` run). The block body
below is checked against the marked region: edit one without the other and the build fails,
so this too cannot drift.

```anchor send
/-- `send(h : G)`: `x ← $ᵗ F`; `key := x • h`, `msg := x • gen`, `st' := x`. -/
def send (gen : G) (st : CKAState F G) : ProbComp (Option (G × G × CKAState F G)) :=
  match st with
  | .sendReady h => do
    let x ← $ᵗ F
    let key := x • h
    let msg := x • gen
    let st' : CKAState F G := .recvReady x
    return some (key, msg, st')
  | .recvReady _ => return none
```
