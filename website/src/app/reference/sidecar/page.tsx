import type { Metadata } from 'next';
import data from '../_data/sidecar.json';
import type { SidecarData } from '../_components/types';
import { RefHero } from '../_components/RefParts';
import SidecarClientView from './SidecarClientView';

const sidecar = data as unknown as SidecarData;

export const metadata: Metadata = {
    title: 'Sidecar HTTP API reference',
    description:
        'Every route of the signing sidecar: what it does, what to send, what comes back, and a curl command to try it. The same list is an OpenAPI 3.1 file.',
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
                        The sidecar is a small program that holds an agent&apos;s key and signs for it. A program in any
                        language asks it over HTTP on the same machine, at <code>{sidecar.base}</code> by default. Start
                        it with <code>vouch sidecar --policy vouch-policy.json</code>. Here are its{' '}
                        {sidecar.routes.length} routes, each with a curl command to try it. The same list is also an{' '}
                        <a
                            className="prose-link"
                            href="https://github.com/vouch-protocol/vouch/blob/main/go-sidecar/openapi.json"
                        >
                            OpenAPI 3.1 file
                        </a>{' '}
                        you can load into any API tool.
                    </>
                }
            />
            <SidecarClientView data={sidecar} />
        </>
    );
}
