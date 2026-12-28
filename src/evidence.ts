import { Evidence, prove, ProveDeps } from './prove';

export interface FailedRun { passed: false; startedAt: string; finishedAt: string; error: string; steps: string[] }

/** Runs the proof and saves a record either way. A failed run is saved, then rethrown. */
export async function proveAndRecord(deps: ProveDeps, save: (record: Evidence | FailedRun) => void): Promise<Evidence> {
  const startedAt = deps.now().toISOString();
  const steps: string[] = [];
  let evidence: Evidence;
  try {
    evidence = await prove({ ...deps, log: (m) => { steps.push(m); deps.log(m); } });
  } catch (e) {
    save({ passed: false, startedAt, finishedAt: deps.now().toISOString(), error: (e as Error).message, steps });
    throw e;
  }
  save(evidence);
  return evidence;
}
