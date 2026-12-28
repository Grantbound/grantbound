# TypeScript Best Practices & Constructive Typing Patterns

Load on demand when reading, writing, or refactoring `.ts` / `.tsx` code in `implement`. Apply [`../../jstack-mode/principles/architecture.md`](../../jstack-mode/principles/architecture.md) (`type-system-discipline` and `boundary-discipline`) first.

---

## Quick-Reference Rule Table

| Rule | Summary |
|---|---|
| **Discriminated unions** | Model variants with a literal discriminant (`kind`, `type`, or `tag`) so impossible states cannot be represented. No optional-field bags. |
| **Branded types** | Brand primitives with `& { readonly __brand: "X" }` so IDs/units cannot be mixed up. Validate once at the boundary via a verifying type guard (`input is AgentId`), never `as`. |
| **Constructive modeling** | Build the shape so illegal values cannot be constructed: `[T, ...T[]]` for non-empty, `[T, T][]` for even length, `start` + `durationMs` for a range. |
| **Simplest total type** | Keep `T[]` while every operation stays total. Strengthen to `NonEmpty<T>` only where the loose type forces `!`, a cast, or a "should never happen" throw. |
| **`unknown` over `any`** | All external data (RPC, `JSON.parse`, IPC, files, env, DB rows) starts as `unknown` and is narrowed before use. |
| **Schemas before hand-rolled guards** | Reuse the repo's schema library (e.g., Zod, Valibot, TypeBox) to own validation and infer the TS type (`z.infer`) rather than maintaining parallel definitions that drift. |
| **No `as` casts** | Every `as` is a potential runtime crash. Cast only after validation; prefer discriminants, narrowing, schemas, branded types, or `satisfies`. |
| **Narrowing hierarchy** | Discriminant switch > `in` operator > `typeof`/`instanceof` > verifying type guard > `as` (last resort). |
| **Verifying type guards** | A guard (`isX`, `hasX`) must actually verify every field it claims. A lying guard is worse than `as`. |
| **Exhaustiveness** | Assign the discriminant to `const _exhaustive: never = x;` in default arms so the compiler flags unhandled variants. |
| **`satisfies` over `as`** | Validates conformance without widening literal types. |
| **Boundary validation** | Parse once where data crosses in into a named domain type (`Record<string, unknown>` stops at the parse). Trust types inside. |
| **Schema-derived types** | Reach for `Pick`, `Omit`, `Parameters`, `ReturnType`, `Awaited`, and `typeof` on generated proto/OpenAPI/SQL types before declaring duplicate interfaces. |
| **Object args** | Pass named option objects instead of long positional lists (skip on hot paths like per-frame renders, tokenizers, or parsers). |
| **Real tests & structured telemetry** | Prefer real framework test primitives with leak/disposable checks over brittle mocks; use structured loggers with trace/entity IDs instead of `console.log`. |

---

## Code Patterns

### 1. Branded Types

Brand primitives so they cannot be swapped accidentally. Validate once at the boundary; downstream code trusts the type.

```ts
type AgentId = string & { readonly __brand: "AgentId" };

function isAgentId(input: string): input is AgentId {
  return isUUID(input);
}

function parseAgentId(input: string): AgentId {
  if (!isAgentId(input)) throw new Error(`Invalid agent id: ${input}`);
  return input;
}

function focusAgent(id: AgentId): void {
  /* id is trusted without re-checking */
}
```

### 2. Discriminated Unions

Pick one discriminant name (`kind`, `type`, `tag`) and stick to it across the codebase.

```ts
// Don't: boolean + optionals lets contradictory states exist
type DiffState = { loading: boolean; diff?: GitDiff; error?: string };

// Do: only valid states exist
type DiffState =
  | { kind: "loading" }
  | { kind: "ready"; diff: GitDiff }
  | { kind: "error"; error: string };
```

### 3. Constructive Modeling & Simplest Total Type

Make illegal values unconstructable instead of policing a loose shape with comments and runtime throws:

```ts
type NonEmpty<T> = [T, ...T[]];
type Pairs<T> = [T, T][];

// Don't: comment holds the invariant
type BadRange = { start: Date; end: Date }; // start <= end

// Do: negative duration cannot be represented; derive end via helper
type TimeRange = { start: Date; durationMs: number };

const isNonEmpty = <T>(arr: T[]): arr is NonEmpty<T> => arr.length > 0;

function newestSession(sessions: NonEmpty<Session>): Session {
  return sessions[0]; // no non-null assertion (!) needed
}

// Keep T[] when total: empty array sums cleanly to 0
const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);
```

### 4. `unknown`, Schemas Before Guards & No `as` Casts

Let one runtime schema own validation and infer the TypeScript type. When the type comes first, annotate the schema (`z.ZodType<User>`) so the compiler rejects a schema that proves less than the type:

```ts
import { z } from "zod";

const UserSchema = z.object({
  id: z.string().uuid(),
  role: z.enum(["admin", "member"]),
});

type User = z.infer<typeof UserSchema>;

function parseUser(input: unknown): User {
  return UserSchema.parse(input); // use safeParse when failure is an expected branch
}

// Type-first verification: removing a required field fails compilation
type Profile = { id: string; name: string };
const ProfileSchema: z.ZodType<Profile> = z.object({
  id: z.string(),
  name: z.string(),
});
```

When removing an existing `as` cast, fix why TypeScript could not infer: add a discriminant, narrow an overly wide `Record<string, unknown>`, parse at the untyped boundary, or use `satisfies` / a branded type.

### 5. Narrowing Hierarchy, Verifying Guards & Exhaustiveness

Order of preference: (1) discriminated union `switch`/`if`, (2) `in` operator, (3) `typeof`/`instanceof`, (4) verifying user-defined type guard, (5) `as` cast only after validation.

```ts
function area(s: Shape): number {
  switch (s.kind) {
    case "circle":
      return Math.PI * s.radius ** 2;
    case "rect":
      return s.width * s.height;
    default: {
      const _exhaustive: never = s;
      return _exhaustive;
    }
  }
}

function handle(s: Shape): void {
  switch (s.kind) {
    case "circle":
      drawCircle(s);
      break;
    case "rect":
      drawRect(s);
      break;
    default: {
      const _exhaustive: never = s;
      void _exhaustive;
    }
  }
}
```

### 6. `satisfies` Over `as`

```ts
// Don't: widens and loses literal types
const bad = { theme: "dark", cols: 3 } as Config;

// Do: validates conformance AND preserves literal types ("dark", 3)
const config = { theme: "dark", cols: 3 } satisfies Config;
```

### 7. Boundary Validation, Schema-Derived Types & Object Args

- **Wire formats** (Protobuf, JSON-RPC): parse with `ignoreUnknownFields` so forward-compatible additions never break older clients.
- **Persisted JSON:** store a versioned blob and wrap `JSON.parse` in `try/catch` + schema parse. Never re-validate deep in call chains.
- **Derive from generated schemas:**
  ```ts
  import type { ChecksMessage } from "<generated module>";
  function renderChecks(s: Pick<ChecksMessage, "totalCount" | "checks">) { /* ... */ }
  ```
- **Named object arguments:** Prefer `openFile({ uri, selection })` over error-prone positional argument lists (skip on tight hot loops where object allocation matters).
