export class ApiError extends Error {
  constructor(status, code, message, details = undefined) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.details = details
  }
}

export function fail(status, code, message, details) {
  throw new ApiError(status, code, message, details)
}

export function assert(condition, status, code, message, details) {
  if (!condition) fail(status, code, message, details)
}
