import type { Metadata } from 'next';
import Link from 'next/link';

export const metadata: Metadata = {
    title: 'Robotics - Vouch Protocol',
    description:
        'Open, vendor-neutral trust and accountability for robots and embodied agents: hardware-rooted identity, model and config provenance, cryptographically enforced physical limits, a robot-to-robot handshake, an encrypted black box, a verifiable kill switch, a scannable passport, a living-trust heartbeat, credential revocation, an accountable safety record, signed sensor perception provenance, an offline delegation lease, a physical quorum for high-consequence actions, lifecycle credentials for ownership transfer and decommissioning, a regulatory conformance profile mapping credentials to safety and AI regulations, post-quantum signing by default for a robot\'s decade-long life, cross-embodiment identity continuity so one accountable agent can move between robot bodies, a physical custody handoff chain across human and robot actors, bounded, revocable access to physical infrastructure like doors, elevators, and chargers, fused-sensor provenance that binds a robot\'s fused world model to the exact sensor frames that produced it, self-attested wear that narrows a robot\'s capability envelope as it degrades, and privacy-preserving bystander-consent evidence that binds the basis for a capture to the capture itself.',
};

const CAPABILITIES = [
    {
        num: 'i.',
        title: 'Hardware-rooted identity',
        body: 'A robot gets an identity bound to a TPM or secure element. The make, model, serial, and lifecycle history are signed, and the binding cannot be cloned to other hardware. The open alternative to closed or state-run robot-ID schemes.',
        module: 'vouch.profiles.robotics.identity',
    },
    {
        num: 'ii.',
        title: 'Model & config provenance',
        body: 'A signed record of the model, weights hash, safety policy, and config a robot is running. It is re-signed on every over-the-air update, so you can always prove what software was running, even after the fact.',
        module: 'vouch.profiles.robotics.provenance',
    },
    {
        num: 'iii.',
        title: 'Physical capability scope',
        body: 'Max force, a slower speed near people, allowed zones, and shift windows, carried in a signed credential and checked before the actuator moves. A delegated scope can only narrow, never widen, its parent.',
        module: 'vouch.profiles.robotics.capability',
    },
    {
        num: 'iv.',
        title: 'Robot-to-robot handshake',
        body: 'Two robots from different trust domains authenticate and agree a cooperation session before acting together. The session scope is the intersection of what each robot offers, gated by a domain trust policy.',
        module: 'vouch.profiles.robotics.handshake',
    },
    {
        num: 'v.',
        title: 'Black box & kill switch',
        body: 'An encrypted, tamper-evident flight recorder: the chain proves nothing was changed, and only the key opens the payloads. Plus a verifiable emergency stop that proves who issued it, and that only an attested authority can trigger it.',
        module: 'vouch.profiles.robotics.blackbox',
    },
    {
        num: 'vi.',
        title: 'Scannable passport',
        body: 'A compact passport in a QR or NFC tag, so anyone can check a robot\'s owner, authorized actions, certification, and standing offline, with no network call.',
        module: 'vouch.profiles.robotics.passport',
    },
    {
        num: 'vii.',
        title: 'Living trust heartbeat',
        body: 'A robot heartbeats with a signed summary of what it physically did each interval (peak force, peak speed, speed near people, zone breaches) and whether it stayed inside its envelope. It is trusted only while a fresh, in-envelope heartbeat keeps arriving, so trust is earned continuously rather than granted once at the factory.',
        module: 'vouch.profiles.robotics.liveness',
    },
    {
        num: 'viii.',
        title: 'Credential revocation',
        body: 'Retire a single capability, provenance, or identity credential through a status list, or kill a whole robot identity at the DID level when a key is compromised or a robot is captured. The same two-level revocation the rest of Vouch uses, applied to robots.',
        module: 'vouch.profiles.robotics.revocation',
    },
    {
        num: 'ix.',
        title: 'Accountable safety record',
        body: 'A tamper-evident, append-only ledger of incidents, near-misses, overrides, and kill-switch events, summarized into a portable signed record of a robot\'s safety standing that travels with it across owners, insurers, and regulators.',
        module: 'vouch.profiles.robotics.safety_record',
    },
    {
        num: 'x.',
        title: 'Perception provenance',
        body: 'A robot signs the provenance of each captured sensor frame at capture: the frame hash, the sensor, the modality, and the time, hash-linked into a tamper-evident log. It can prove what its cameras and lidar actually saw, and a substituted frame is detectable.',
        module: 'vouch.profiles.robotics.perception',
    },
    {
        num: 'xi.',
        title: 'Offline delegation lease',
        body: 'A short-lived, scope-bounded grant a disconnected robot can verify and act on with no network call. Leases nest, each sub-grant only narrowing the one above, so a vendor can lease to an integrator, the integrator to an operator, and the operator to the robot, all verifiable.',
        module: 'vouch.profiles.robotics.lease',
    },
    {
        num: 'xii.',
        title: 'Physical quorum',
        body: 'A cryptographic two-person rule for high-consequence actions. Applying large force near a person, or an irreversible move, can require M of N attested approvers to each sign off before the robot is authorized to act.',
        module: 'vouch.profiles.robotics.physical_quorum',
    },
    {
        num: 'xiii.',
        title: 'Lifecycle and decommissioning',
        body: 'A robot outlives its first owner. Ownership transfers chain into a verifiable chain of custody, the current key can authorize its successor to form a key history, and a signed decommission retires the robot at end of life so a verifier refuses to trust it.',
        module: 'vouch.profiles.robotics.lifecycle',
    },
    {
        num: 'xiv.',
        title: 'Regulatory conformance',
        body: "A machine-checkable mapping from a robot's credentials to the clauses of public safety and AI regulations, ISO 10218 and 15066, the EU Machinery Regulation, the EU AI Act, and UL 3300. A checker reports which clauses the credentials satisfy, and an assessor can sign a conformance attestation an auditor consumes.",
        module: 'vouch.profiles.robotics.conformance',
    },
    {
        num: 'xv.',
        title: 'Post-quantum by default',
        body: 'A robot fielded today runs for decades, longer than classical signatures are expected to stay safe. Robot credentials carry a post-quantum proof set, an eddsa-jcs-2022 proof and an mldsa44-jcs-2024 proof over the same document, and verification accepts a classical credential or a proof set so a fleet moves to post-quantum without breaking the credentials already in the field.',
        module: 'vouch.profiles.robotics.pq',
    },
    {
        num: 'xvi.',
        title: 'Cross-embodiment continuity',
        body: 'An AI agent can run on one robot body today and a different body tomorrow. An embodiment credential binds the agent to a body and its hardware root for a period, signed by the agent\'s own key, and linking each embodiment forms a continuity chain that proves the same accountable agent persisted across bodies. A fork check confirms the agent was never active in two bodies at once.',
        module: 'vouch.profiles.robotics.embodiment',
    },
    {
        num: 'xvii.',
        title: 'Physical custody handoff',
        body: 'A task or object passes across a chain of actors, human and robot. Each handoff is a signed record that the receiver accepted custody, so a chain establishes who held the task at any moment and a physical-world incident traces to the exact hop. A condition attested at each handoff localizes damage or loss to the holder responsible for it.',
        module: 'vouch.profiles.robotics.custody',
    },
    {
        num: 'xviii.',
        title: 'Infrastructure access',
        body: 'A robot in a warehouse, hospital, or building needs to open doors, call elevators, dock at chargers, and operate machines. An operator issues a signed access grant naming a resource, the permitted operations, an optional zone, and a time window. The robot presents a signed request for one operation, and the resource authorizes it offline: valid operator grant, valid robot request, operation permitted, moment in window. The grant and the request together are a tamper-evident, attributable record of the access, and a sub-grant can only narrow what it inherits.',
        module: 'vouch.profiles.robotics.access',
    },
    {
        num: 'xix.',
        title: 'Fused-sensor provenance',
        body: 'A robot rarely acts on a single frame. It fuses camera, lidar, and radar into one world model and acts on that. A fused-perception attestation binds the fused output to the exact set of input frame hashes and the fusion method that produced it, signed by the robot. A verifier reproduces the input digest and the output hash, so the fusion commits to exactly those inputs, and checking each input against the robot\'s signed perception log confirms every fused input traces to a frame it actually recorded, so a manipulated fusion result or a dropped input is detectable.',
        module: 'vouch.profiles.robotics.fusion',
    },
    {
        num: 'xx.',
        title: 'Wear and degradation',
        body: 'A robot does not stay as capable as it left the factory: actuators wear, sensors drift, error rates creep up. It signs its own degradation as a wear level bound to its identity, hash-linked over time so the history is tamper-evident. A deterministic rule derives a physical scope whose force and speed caps are scaled down by the wear level, and the result is a valid attenuation of the original, so a worn robot operates inside a tighter, verifiable envelope instead of the static limit it shipped with.',
        module: 'vouch.profiles.robotics.wear',
    },
    {
        num: 'xxi.',
        title: 'Bystander consent',
        body: 'A robot in a shared or public space captures people incidentally. It records the basis on which a capture was permitted, bound to the specific capture by its hash and to its own identity, holding only hashes and never an image or anyone\'s identifying data. A bystander can sign a consent token bound to that one capture, so their consent verifies only against the recording it was given for and cannot be replayed to another. The robot signs evidence tying the capture to a consent basis, explicit token, posted notice, legitimate interest, or a redaction it applied.',
        module: 'vouch.profiles.robotics.consent',
    },
];

export default function RoboticsPage() {
    return (
        <>
            {/* Hero */}
            <section className="border-b border-rule">
                <div className="container-wide py-16 md:py-24">
                    <div className="eyebrow mb-5">Robotics</div>
                    <h1 className="font-serif font-semibold text-ink leading-[1.08] tracking-tight mb-6 max-w-[860px] text-[clamp(2.2rem,4.6vw,3.4rem)]">
                        Identity and accountability for robots.
                    </h1>
                    <p className="text-ink-soft text-[1.15rem] leading-snug max-w-prose mb-4">
                        As robots and embodied agents act in the physical world, they raise the same
                        questions a software agent does, and a few new ones. Who is this robot? What
                        software is it running? What is it allowed to do, and how fast near a person? Who
                        can stop it? Vouch answers all of these with open, vendor-neutral credentials.
                    </p>
                    <p className="text-ink-soft text-[1rem] leading-relaxed max-w-prose">
                        Every piece below is built on the same Verifiable Credentials as the rest of
                        Vouch, so it verifies with the Python, Rust, TypeScript, and Go SDKs. A curated
                        surface, verifying a robot credential, identity, conformance, passport, action
                        checks, and post-quantum signing, authorizing infrastructure access, and verifying
                        fused-sensor provenance, wear, bystander consent, embodiment continuity, and a
                        custody chain, is also callable from the C, C++, .NET, JVM, and Swift wrappers, so
                        an app in any of those languages can verify and integrate.
                        These are open formats and reference implementations; hosted black-box storage
                        and fleet-scale infrastructure are left to whoever deploys them.
                    </p>
                </div>
            </section>

            {/* Capabilities */}
            <section className="border-b border-rule">
                <div className="container-wide py-16">
                    <div className="section-heading mb-8">
                        <span className="num">§ I</span>
                        <h2>What Vouch handles in robotics</h2>
                    </div>
                    <div className="grid md:grid-cols-2 gap-10">
                        {CAPABILITIES.map((cap) => (
                            <div key={cap.title} className="border-t-2 border-ink pt-5">
                                <div className="eyebrow-faint mb-2">{cap.num}</div>
                                <h3 className="font-serif font-semibold text-[1.3rem] tracking-tight mb-3">
                                    {cap.title}
                                </h3>
                                <p className="text-ink-soft leading-relaxed mb-4">{cap.body}</p>
                                <span className="font-mono text-burgundy text-[0.72rem] tracking-wider">
                                    {cap.module}
                                </span>
                            </div>
                        ))}
                    </div>
                </div>
            </section>

            {/* Worked accountability flows */}
            <section className="border-b border-rule">
                <div className="container-wide py-16">
                    <div className="section-heading mb-8">
                        <span className="num">§ II</span>
                        <h2>Worked accountability flows</h2>
                    </div>
                    <div className="grid md:grid-cols-2 gap-10">
                        <div className="border-t-2 border-ink pt-5">
                            <h3 className="font-serif font-semibold text-[1.3rem] tracking-tight mb-3">
                                Regulatory evidence pack
                            </h3>
                            <p className="text-ink-soft leading-relaxed mb-4">
                                A robot assembles the credentials it already holds, identity, model
                                provenance, physical scope, safety record, a heartbeat carrying a motion
                                digest, and perception provenance, and the conformance checker maps them
                                onto all five built-in profiles: EU AI Act high-risk, ISO 10218,
                                ISO/TS 15066, EU Machinery Regulation 2023/1230, and UL 3300. Each clause
                                reads CONFORMS or names the exact gap, and an assessor signs one
                                point-in-time conformance attestation per profile that verifies offline.
                                Runnable in Python, TypeScript, Go, and Rust with byte-identical report
                                digests.
                            </p>
                            <span className="font-mono text-burgundy text-[0.72rem] tracking-wider">
                                examples/robotics_ai_act_evidence_pack.py
                            </span>
                        </div>
                        <div className="border-t-2 border-ink pt-5">
                            <h3 className="font-serif font-semibold text-[1.3rem] tracking-tight mb-3">
                                VLA accountability loop
                            </h3>
                            <p className="text-ink-soft leading-relaxed mb-4">
                                A robot driven by a vision-language-action model (such as Gemini Robotics
                                ER 2) composes three primitives into one control loop: model provenance
                                verified on load, so autonomy never starts on unverified weights or
                                config; a pre-actuation gate that checks every planned action against the
                                signed physical capability scope, denying an over-speed motion near a
                                human or a move outside an allowed zone before it is attempted; and an
                                encrypted, hash-linked black box recording every decision, so the record
                                is tamper-evident after the fact. The scope-gate verify side is callable
                                from every wrapper SDK.
                            </p>
                            <span className="font-mono text-burgundy text-[0.72rem] tracking-wider">
                                examples/robotics_vla_accountability_loop.py
                            </span>
                        </div>
                        <div className="border-t-2 border-ink pt-5">
                            <h3 className="font-serif font-semibold text-[1.3rem] tracking-tight mb-3">
                                ROS 2 action gate
                            </h3>
                            <p className="text-ink-soft leading-relaxed mb-4">
                                The same loop as a ready-made ROS 2 node for Jazzy and Humble. It sits
                                between the planner and the actuators and lets an action through only
                                when a planner the robot trusts signed it, or a planner holding an
                                operator&apos;s grant, and when it fits the robot&apos;s limits. A grant
                                can only narrow what the robot may do. Every decision goes into the black
                                box, and actuators get only the fields the gate checked. It also runs on a
                                Raspberry Pi, 64-bit or 32-bit.
                            </p>
                            <span className="font-mono text-burgundy text-[0.72rem] tracking-wider">
                                integrations/ros2
                            </span>
                        </div>
                    </div>
                </div>
            </section>

            {/* Guides and FAQ */}
            <section className="border-b border-rule">
                <div className="container-wide py-16">
                    <div className="section-heading mb-6">
                        <span className="num">§ III</span>
                        <h2>Guides and questions</h2>
                    </div>
                    <p className="text-ink-soft leading-relaxed max-w-prose mb-6">
                        Build and verify each capability with the robotics guide, or browse the
                        robotics questions. Both live alongside the rest of Vouch&apos;s guides and
                        FAQ, filtered to embodied agents.
                    </p>
                    <div className="flex flex-wrap gap-3">
                        <Link href="/help/#robotics" className="btn-primary">
                            Robotics guide
                        </Link>
                        <Link href="/faq/#robotics" className="btn-secondary">
                            Robotics FAQ
                        </Link>
                    </div>
                </div>
            </section>

            {/* Standards + links */}
            <section className="border-b border-rule">
                <div className="container-wide py-16">
                    <div className="section-heading mb-6">
                        <span className="num">§ IV</span>
                        <h2>Open, and headed for the standards bodies</h2>
                    </div>
                    <p className="text-ink-soft leading-relaxed max-w-prose mb-6">
                        The robot identity, provenance, and passport are Verifiable Credential profiles,
                        a natural fit to incubate alongside the existing W3C Credentials work. The
                        physical-safety and emergency-stop pieces are positioned for IEEE and ISO/TC 299
                        (Robotics). The methods are published as open defensive disclosures so they stay
                        free for everyone to implement.
                    </p>
                    <div className="flex flex-wrap gap-3">
                        <a
                            href="https://github.com/vouch-protocol/vouch/blob/main/docs/robotics.md"
                            target="_blank"
                            rel="noopener noreferrer"
                            className="btn-primary"
                        >
                            Robotics documentation
                        </a>
                        <a
                            href="https://github.com/vouch-protocol/vouch/tree/main/vouch/robotics"
                            target="_blank"
                            rel="noopener noreferrer"
                            className="btn-secondary"
                        >
                            Source on GitHub
                        </a>
                        <Link href="/tools/" className="btn-secondary">
                            All tools
                        </Link>
                    </div>
                </div>
            </section>
        </>
    );
}
