export interface ProviderOperationStep {
  index: number
  status: string
  errorCode: string | null
  name?: string
  renamed?: boolean
}

export interface ProviderOperation {
  runId: string
  targetCommandId: string
  waitState: 'WAITING_CONFIRMATION' | 'WAITING_PROVIDER'
  waitCommand: 'CONFIRM_PROVIDER_PLAN' | 'REPLAN_PROVIDER_PLAN' | 'QUERY_PROVIDER_OPERATION' | string
  phase: 'OBJECTS' | 'COMMIT'
  operationRef: string
  planHash: string
  expiresAt: string | null
  sideEffectState: string
  summary: string
  canConfirm: boolean
  expired: boolean
  errorCode: string | null
  steps: ProviderOperationStep[]
  stepsOmitted: number
  counts: Record<string, number | null> | null
  eventSequence: number
  eventTime: string
}

export interface ProviderOperationResponse {
  operation: ProviderOperation | null
}

export interface ProviderConfirmationResult {
  commandId: string
  status: string
  idempotent: boolean
  replanExpired: boolean
}
