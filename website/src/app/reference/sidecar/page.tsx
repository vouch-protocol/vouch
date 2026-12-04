import type { Metadata } from 'next';
import data from '../_data/sidecar.json';
import type { SidecarData } from '../_components/types';
import { RefHero } from '../_components/RefParts';
import SidecarClientView from './SidecarClientView';

const sidecar = data as unknown as SidecarData;

export const metadata: Metadata = {
    title: 'Sidecar HTTP API reference',
    description:
        'Every route of the signing sidecar: what it does, what it takes, what it answers, and a curl command for each, from the OpenAPI 3.1 document generated from its route table.',
};

export default function SidecarReferencePage() {
    return (
        <>
            <RefHero
                eyebrow="Reference · Sidecar HTTP API"
                title="Every route of the signing sidecar."
                current="/reference/sidecar/"
                lede={
                    <>
                        The sidecar holds an agent&apos;s key and signs for any language over local HTTP, at{' '}
                        <code>{sidecar.base}</code> by default. Start it with <code>vouch sidecar --policy vouch-policy.json</code>
                        . Here are its {sidecar.routes.length} routes with a curl command for each. The same contract is
                        an{' '}
                        <a
                            className="prose-link"
                            href="https://github.com/vouch-protocol/vouch/blob/main/go-sidecar/openapi.json"
                        >
                            OpenAPI 3.1 document
                        </a>{' '}
                        you can load into any API tool.
                    </>
                }
            />
            <SidecarClientView data={sidecar} />
        </>
    );
}
