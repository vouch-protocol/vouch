import data from '../_data/refusals.json';

/**
 * The fixed codes a refusal can carry, each with one plain line on what it
 * means, in the same order in every language. They come from
 * `refusalCodes` in scripts/reference/help.json, through
 * scripts/reference/gen_refusals.py. Change them there.
 */
export const REFUSAL_CODES: readonly { code: string; meaning: string; newIn?: string }[] = data.codes;
