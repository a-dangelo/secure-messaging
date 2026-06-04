/-
Copyright (c) 2026 BAIF. All rights reserved.
Released under Apache 2.0 license as described in the file LICENSE.
-/

/-!
# Demo source for the code-display catalogue

A tiny self-contained declaration shown two ways on the "Showing source code" page:
once via **anchors** (syntax-highlighted, but it needs the `-- ANCHOR` markers below and
SubVerso extraction) and once via the **by-name source block** (plain, but no markers and
no extra build infra). The markers delimit the region the anchor technique includes; the
by-name block reads the *same* declaration's source span by name, ignoring the markers.
-/

namespace SMDocs.AnchorDemo

-- ANCHOR: ratchet
/-- One step of a toy symmetric key ratchet: fold fresh `input` into the running
`chainKey`, returning the next chain key and a derived message key. -/
def ratchet (chainKey input : Nat) : Nat × Nat :=
  let next := chainKey * 1000003 + input
  (next, next % 256)
-- ANCHOR_END: ratchet

end SMDocs.AnchorDemo
