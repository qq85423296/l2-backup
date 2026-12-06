export class AgentError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause ? { cause: options.cause } : undefined);
    this.name = 'AgentError';
    this.code = code;
    this.retryable = Boolean(options.retryable);
    if (options.details !== undefined) this.details = options.details;
    // Optional, explicitly safe operation coordinates. Never put confirmToken,
    // upstream error text, authorization URLs, or local file contents here.
    for (const key of ['phase', 'sideEffectState', 'operationRef', 'planHash', 'expiresAt', 'runId']) {
      if (options[key] !== undefined) this[key] = options[key];
    }
  }
}

export function asAgentError(error, fallbackCode = 'INTERNAL_ERROR') {
  if (error instanceof AgentError) return error;
  if (error && typeof error.code === 'string' && /^[A-Z][A-Z0-9_]{1,63}$/.test(error.code)
    && typeof error.retryable === 'boolean') {
    return new AgentError(error.code, error.message || String(error), {
      cause: error,
      retryable: error.retryable,
      ...(typeof error.sideEffectState === 'string' ? { sideEffectState: error.sideEffectState } : {}),
    });
  }
  return new AgentError(fallbackCode, error?.message || String(error), { cause: error });
}

export function publicError(error) {
  const normalized = asAgentError(error);
  const safe = {
    code: normalized.code,
    message: normalized.message,
    retryable: normalized.retryable,
  };
  for (const key of ['phase', 'sideEffectState', 'operationRef', 'planHash', 'expiresAt', 'runId']) {
    if (typeof normalized[key] === 'string' && normalized[key].length <= 512) safe[key] = normalized[key];
  }
  if (Array.isArray(normalized.providerSteps)) {
    safe.providerSteps = normalized.providerSteps.slice(0, 500).map((step) => ({
      index: step.index,
      status: step.status,
      errorCode: step.errorCode,
      ...(step.name !== undefined ? { name: String(step.name).slice(0, 255) } : {}),
      ...(step.renamed !== undefined ? { renamed: Boolean(step.renamed) } : {}),
    }));
    safe.providerStepsOmitted = Math.max(0, Number(normalized.providerStepsOmitted) || 0);
  }
  if (normalized.providerCounts && typeof normalized.providerCounts === 'object') {
    safe.providerCounts = normalized.providerCounts;
  }
  return safe;
}
