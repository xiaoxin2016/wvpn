# CLAUDE.md

Rules for any change to this repository. They apply to people and to AI agents
alike, through implementation, review, testing and release.

## 9. Software engineering attack surface and security governance
   These requirements are mandatory for all software changes and must be
   enforced throughout implementation, review, testing, and release.

   9.1 Minimize exposure
   a. Expose only the interfaces, resources, data, and functionality required
      by the user. This includes HTML, frontend bundles, static assets, and
      frontend-callable APIs. Do not put complete sensitive business logic,
      privileged configuration, secrets, internal comments, debug details, or
      analysis clues in client-accessible content.
   b. Treat all frontend code and endpoints as inspectable and directly
      callable. Minification, obfuscation, hidden controls, and frontend checks
      are not security controls; enforce security-sensitive logic server-side.

   9.2 Enforce privilege boundaries
   a. Higher-privilege interfaces and capabilities MUST NOT be discoverable or
      accessible to lower-privilege users. Enforce deny-by-default,
      least-privilege, function-level and object-level authorization at the
      trusted backend boundary; never rely on frontend hiding or route guards.
   b. Unauthorized requests must not disclose privileged data or unnecessary
      details about protected functions and resources.

   9.3 Encapsulate module interfaces
   a. Modules MUST expose only small, stable, high-cohesion APIs. Keep internal
      implementation details private; callers should use focused interfaces
      (e.g. `sendRequest()`) without managing retries, encryption, connection
      pools, or other internal mechanisms.
   b. Callers must not be able to bypass required security controls through
      lower-level methods or exposed internal state.

   9.4 Validate inputs and minimize responses
   a. Validate all external inputs at the server boundary. Strictly bound and
      validate pagination and query controls, including `limit` and `offset`;
      reject malformed, negative, excessive, or unbounded requests. Apply
      appropriate rate limits and controls against bulk extraction.
   b. Return only explicitly approved fields using DTOs, projections, or
      allowlisted schemas. NEVER serialize database Entity/ORM objects
      directly. Apply data-level authorization to list, search, export, batch,
      and single-record operations alike.

   9.5 Mandatory security test gates
   a. Every requirement in Section 9 MUST be covered by automated tests or
      enforceable CI/CD checks, including frontend exposure checks, API
      inventory, role-based negative authorization tests, input and pagination
      boundary tests, response-field/Entity serialization checks, and bulk
      access controls, as applicable.
   b. Security gates MUST run before the corresponding release. Any failed,
      skipped, unavailable, or inconclusive mandatory check MUST block
      publication/deployment. No affected version may be released until the
      issue is fixed and all required checks pass; exceptions require explicit
      documented security approval and must be time-limited.
