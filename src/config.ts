export const STACK_NAME = 'AgentProofRestore';
export const DB_NAME = 'proofdb';
export const DEMO_SCHEMA = 'proof_demo';
/** Read-only database user. Logs in with a short-lived IAM token, never a password. */
export const VERIFIER_USER = 'proof_verifier';
/** Every restored instance starts with this. Cleanup refuses to delete anything else. */
export const RESTORED_PREFIX = 'apr-verify-';
