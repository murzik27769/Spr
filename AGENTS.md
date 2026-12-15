# Engineering rules
- Keep the application a modular monolith; place business rules in services, not HTTP handlers.
- PostgreSQL is the source of truth. Mutations of stock and movement history share one transaction.
- Use parameterized SQL, UUID identifiers, UTC timestamps, and non-negative stock constraints.
- Keep frontend in strict TypeScript and make every visible action perform a real API operation.
- Never commit real secrets. Demo credentials are local-only and documented.
