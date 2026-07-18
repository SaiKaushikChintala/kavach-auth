// lib/auth/errors.ts

export class InvalidCredentialsError extends Error {
  readonly status = 401
  constructor() {
    super("Invalid email or password")
    this.name = "InvalidCredentialsError"
  }
}

export class SessionExpiredError extends Error {
  readonly status = 401
  constructor() {
    super("Session has expired")
    this.name = "SessionExpiredError"
  }
}

export class TokenReplayError extends Error {
  readonly status = 401
  constructor() {
    super("Token reuse detected — all sessions revoked")
    this.name = "TokenReplayError"
  }
}

export class OAuthStateError extends Error {
  readonly status = 400
  constructor() {
    super("OAuth state mismatch — possible CSRF attack")
    this.name = "OAuthStateError"
  }
}

export class RateLimitError extends Error {
  readonly status = 429
  constructor(message = "Too many requests — please try again later") {
    super(message)
    this.name = "RateLimitError"
  }
}

export class LastAuthMethodError extends Error {
  readonly status = 400
  constructor() {
    super("Cannot remove the last authentication method")
    this.name = "LastAuthMethodError"
  }
}

export class WeakPasswordError extends Error {
  readonly status = 400
  constructor(message = "Password does not meet the minimum requirements") {
    super(message)
    this.name = "WeakPasswordError"
  }
}

export class UnauthorizedError extends Error {
  readonly status = 401
  constructor(message = "Unauthorized") {
    super(message)
    this.name = "UnauthorizedError"
  }
}

export class ForbiddenError extends Error {
  readonly status = 403
  constructor(message = "Forbidden") {
    super(message)
    this.name = "ForbiddenError"
  }
}

export class AccountExistsError extends Error {
  readonly status = 409
  constructor(message = "An account with this email already exists — sign in instead") {
    super(message)
    this.name = "AccountExistsError"
  }
}

export class NoAccountError extends Error {
  readonly status = 404
  constructor(message = "No account found for this email — sign up first") {
    super(message)
    this.name = "NoAccountError"
  }
}

export class ValidationError extends Error {
  readonly status = 400
  constructor(message = "Invalid request") {
    super(message)
    this.name = "ValidationError"
  }
}

export class InvalidTokenError extends Error {
  readonly status = 400
  constructor(message = "This link is invalid or has expired") {
    super(message)
    this.name = "InvalidTokenError"
  }
}

export const isKavachError = (err: unknown): err is Error & { status: number } =>
  err instanceof Error && "status" in err

export const toErrorResponse = (err: unknown): Response => {
  if (isKavachError(err)) {
    return Response.json({ error: err.message }, { status: err.status })
  }
  console.error("[kavach] unhandled error:", err)
  return Response.json({ error: "Internal server error" }, { status: 500 })
}
