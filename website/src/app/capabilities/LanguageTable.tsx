import Link from 'next/link';
import data from '../../../../sdks/features.json';

/**
 * What a developer can do, and in which languages. Read at build time from
 * sdks/features.json, the list that scripts/reference/check_features.py
 * keeps in step with the code. A language shows when that list gives it a
 * public name for the feature.
 */

const LANGUAGES: { key: string; name: string }[] = [
  { key: 'python', name: 'Python' },
  { key: 'typescript', name: 'TypeScript' },
  { key: 'go', name: 'Go' },
  { key: 'rust', name: 'Rust' },
  { key: 'cpp', name: 'C++' },
  { key: 'dotnet', name: '.NET' },
  { key: 'java', name: 'Java' },
  { key: 'swift', name: 'Swift' },
];

interface Feature {
  id: string;
  what: string;
  names: Record<string, unknown>;
}

const FEATURES = (data as { features: Feature[] }).features;

function languagesOf(feature: Feature): string[] {
  return LANGUAGES.filter(({ key }) => typeof feature.names[key] === 'string').map(({ name }) => name);
}

export default function LanguageTable() {
  return (
    <section className="mt-20" aria-labelledby="by-language">
      <h2 id="by-language" className="font-serif text-[1.8rem] md:text-[2.1rem] leading-tight tracking-tight mb-3">
        What you can do, in each language
      </h2>
      <p className="text-ink-soft leading-relaxed max-w-prose mb-8">
        Every feature, and the languages it works in today. The SDKs run one shared core, so a feature gives the same
        answer in each of them. The name to use in each language is in the{' '}
        <Link href="/help/#shared-names" className="text-burgundy no-underline border-b border-burgundy">
          list of shared names
        </Link>
        .
      </p>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-[0.95rem] border-collapse">
          <thead>
            <tr className="border-b border-rule">
              <th scope="col" className="py-2 pr-6 font-semibold text-ink">
                What you can do
              </th>
              <th scope="col" className="py-2 font-semibold text-ink">
                Languages
              </th>
            </tr>
          </thead>
          <tbody>
            {FEATURES.map((feature) => {
              const languages = languagesOf(feature);
              if (languages.length === 0) return null;
              return (
                <tr key={feature.id} className="border-b border-rule align-top">
                  <td className="py-2.5 pr-6 text-ink leading-snug">{feature.what}</td>
                  <td className="py-2.5 text-ink-soft leading-snug min-w-[12rem]">
                    {languages.length === LANGUAGES.length ? 'All eight' : languages.join(', ')}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}
