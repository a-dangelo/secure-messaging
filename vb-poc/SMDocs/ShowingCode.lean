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

-- The `anchor` block re-highlights real source via SubVerso, extracted from this project.
set_option verso.exampleProject "vb-poc"
set_option verso.exampleModule "SMDocs.Examples.AnchorDemo"

#doc (Manual) "Showing source code" =>
%%%
tag := "showing_code"
%%%

Two techniques can show a definition's actual *body* (not just its signature). They make
opposite trade-offs, shown here on the same toy declaration, `ratchet`:

# By-name source block — no markers, no extra build

The `ratchet` source below is pulled from the live environment _by declaration name_ (via
its source range), at doc-build time. There are no `-- ANCHOR` markers in the source and no
SubVerso highlighting step — and it cannot drift from the real code, because renaming the
declaration makes the build fail. The cost: it renders as _plain text_, with no syntax
highlighting and no LSP hover.

:::leanSourceRatchet
:::

The same block works on a real library declaration — here is the actual Diffie-Hellman CKA
construction, `ddhCKA`, shown by name:

:::leanSourceDdhCka
:::

# Anchored source — highlighted, with LSP hover

The *same* `ratchet` declaration, shown via an `anchor` block. SubVerso re-highlights the
real source, so it has full _syntax highlighting_ and _LSP hover_ (point at a name to
see its type). The cost: it needs `-- ANCHOR` / `-- ANCHOR_END` markers around the region in
the source, and a SubVerso extraction step at build time (a `lake build …:highlighted` run).
The block body below is checked against the marked region — edit one without the other and
the build fails, so it cannot drift.

```anchor ratchet
/-- One step of a toy symmetric key ratchet: fold fresh `input` into the running
`chainKey`, returning the next chain key and a derived message key. -/
def ratchet (chainKey input : Nat) : Nat × Nat :=
  let next := chainKey * 1000003 + input
  (next, next % 256)
```
