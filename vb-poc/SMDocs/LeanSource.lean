/-
Copyright (c) 2026 BAIF. All rights reserved.
Released under Apache 2.0 license as described in the file LICENSE.
-/

import VersoManual
import Lean
import SMDocs.Examples.AnchorDemo
import SecureMessaging.CKA.FromDDH.Construction

/-!
# By-name source block (`:::leanSourceRatchet` / `:::leanSourceDdhCka`)

A custom Verso block that shows a declaration's **actual source text** inline — pulled
from the live environment **by declaration name**, with no `-- ANCHOR` markers in the
source and no SubVerso highlighting infrastructure. The body is read at doc-elaboration
time via the declaration's source range, so it cannot drift from the real code (rename
the declaration and the build fails); the trade-off is plain (un-highlighted) rendering.

`declSourceText` is the reusable extractor (the same `findDeclarationRanges?` + source-span
approach VersoBlueprint uses internally). Each `@[directive]` hardcodes a declaration for
the showcase; a production version would take the name as a directive argument.
-/

open Lean
open Verso Genre Manual Doc Elab
open Verso.Doc

namespace SMDocs.LeanSource

/-- The real source text of a declaration, read from its source file by declaration range.
Returns `none` if the declaration, its module, its source file, or its range is unavailable
(e.g. the name was renamed away). `pos.line` is 1-indexed, hence `lo - 1` for the 0-based
array offset. -/
def declSourceText (name : Name) : CoreM (Option String) := do
  let env ← getEnv
  let moduleName? : Option Name :=
    match env.getModuleIdxFor? name with
    | some idx => env.header.moduleNames[idx.toNat]?
    | none => none
  let some moduleName := moduleName? | return none
  let some ranges ← findDeclarationRanges? name | return none
  let range := ranges.range
  -- Resolve the .lean source path. Prefer the source search path (set during
  -- `lake env lean`); fall back to deriving it from the .olean location (which is on
  -- the path during `lake build`, when the directive actually expands).
  let viaSearch ← (← getSrcSearchPath).findModuleWithExt "lean" moduleName
  let path? ← match viaSearch with
    | some p => pure (some p)
    | none =>
      try
        let olean ← Lean.findOLean moduleName
        let p := (System.FilePath.mk
          (olean.toString.replace "/.lake/build/lib/lean/" "/")).withExtension "lean"
        if ← p.pathExists then pure (some p) else pure none
      catch _ => pure none
  let some path := path? | return none
  let source ← IO.FS.readFile path
  let lines := (source.splitOn "\n").toArray
  let lo := range.pos.line
  let hi := range.endPos.line
  let sel := (lines.toList.drop (lo - 1)).take (hi - lo + 1)
  return some (String.intercalate "\n" sel)

/-- Build a plain code block holding `name`'s real source text. -/
def sourceBlockFor (name : Name) : DocElabM (TSyntax `term) := do
  let src ← liftM (declSourceText name)
  let text := src.getD s!"-- source for {name} not found"
  ``(Verso.Doc.Block.code $(quote text))

end SMDocs.LeanSource

open SMDocs.LeanSource in
/-- `:::leanSourceRatchet` — show the demo `ratchet` declaration's source by name. -/
@[directive]
def leanSourceRatchet : DirectiveExpanderOf Unit
  | (), _contents => do sourceBlockFor `SMDocs.AnchorDemo.ratchet

open SMDocs.LeanSource in
/-- `:::leanSourceDdhCka` — show the real `ddhCKA` construction's source by name. -/
@[directive]
def leanSourceDdhCka : DirectiveExpanderOf Unit
  | (), _contents => do sourceBlockFor `ddhCKA
