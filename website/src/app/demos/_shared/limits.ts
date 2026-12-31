import { ask, type Core, type Json } from './wasm';

/**
 * Run a rule that keeps a total, the way every SDK does: the core says what to
 * read and what to write, and `store` keeps it.
 */
export function runLimit(core: Core, store: Map<string, string>, request: Json): Json {
  let next = request;
  for (let round = 0; round < 5; round += 1) {
    const step = ask(core, 'limitsRules', next);
    if (step.next === 'done') return step.answer;
    if (step.next === 'read') next = { ...request, stored: { [step.key]: store.get(step.key) ?? null } };
    else if (step.next === 'swap') {
      store.set(step.key, step.new);
      return step.ifSwapped;
    }
  }
  throw new Error('the core gave no answer');
}

const WORDS: Record<string, string> = {
  over_daily: 'over the limit for the day',
  over_per_transaction: 'over the limit for one payment',
  over_counterparty: 'over the limit for this payee',
  currency_mismatch: 'the budget is in another currency',
  counterparty_required: 'the payment names no payee',
  budget_credential_proof_invalid: 'the budget was changed after it was signed',
  mandate_payer_mismatch: 'the mandate is for another payer',
};

/** A budget's reasons in plain words, with the numbers behind them. */
export function budgetWords(answer: Json): string {
  if (answer.allowed) return '';
  const words = (answer.reasons as string[]).map((r) => WORDS[r] ?? r).join('; ');
  const n = answer.numbers;
  return n && n.spent !== null ? `${words} (spent ${n.spent}, asked ${n.amount}, limit ${n.limit})` : words;
}
