import type { Metadata } from 'next';
import Link from 'next/link';

export const metadata: Metadata = {
    title: 'Robotics',
    description:
        "Know which robot did what, and who allowed it. Vouch Protocol gives each robot an identity it can't fake, limits it checks before it moves, a record no one can quietly change, and checks that work offline.",
};

type Benefit = {
    problem: string;
    title: string;
    body: string;
    seeHow: string;
    tryIt: string;
};

const BENEFITS: Benefit[] = [
    {
        problem: 'A robot breaks something. Which one was it?',
        title: 'Know which robot did it, and who was in control.',
        body: "Each robot's identity is tied to a chip inside it, so it can't be copied to another machine. The record shows whether the robot or a person was driving at that moment.",
        seeHow: '/help/#robotics-identity',
        tryIt: '/demos/robotics/#teleop',
    },
    {
        problem: 'A robot gets more freedom than the job needs.',
        title: 'Give each robot only what the job needs.',
        body: 'How fast it may move near people, where it may go and which doors it may open, for a set time. A permission it passes on can only get smaller.',
        seeHow: '/help/#robotics-capability',
        tryIt: '/demos/robotics/#access',
    },
    {
        problem: 'One wrong move can hurt someone.',
        title: 'Stop a move outside its limits, before it happens.',
        body: 'Each planned move is checked against the limits before the motors get it. A move that could hurt someone can need two or more people to sign off first.',
        seeHow: '/help/#robotics-vla-loop',
        tryIt: '/demos/robotics/#vla-loop',
    },
    {
        problem: 'A robot is stolen, hacked or out of line.',
        title: "Take back a robot's permission.",
        body: 'Cancel one permission, or the whole robot if its key is stolen. A robot working offline uses the last list it got, and refuses risky moves when that list is too old.',
        seeHow: '/help/#robotics-revocation',
        tryIt: '/demos/robotics/#disconnected',
    },
    {
        problem: 'It was fine at the factory. Is it still fine today?',
        title: "A robot stays trusted only while it proves it's staying in bounds.",
        body: 'It keeps sending a short signed report of how fast it moved, how fast near people, and where it went. Each report says whether its moves were checked against its limits, and only a checked report keeps it trusted. If the reports stop, or show it out of bounds, its trust runs out. This applies where the verifier asks for that heartbeat.',
        seeHow: '/help/#robotics-liveness',
        tryIt: '/demos/robotics/#odd',
    },
    {
        problem: 'After an accident, nobody can prove what happened.',
        title: "A record of every move that can't be quietly changed.",
        body: 'A sealed black box logs every decision and every stop, and the robot signs what its cameras saw. Change or swap one entry, and anyone who checks can see it.',
        seeHow: '/help/#robotics-blackbox',
        tryIt: '/demos/robotics/#fusion',
    },
    {
        problem: 'A regulator or an insurer asks for proof.',
        title: 'Show the proof, rule by rule.',
        body: "The robot's signed records are checked against the EU AI Act, ISO 10218 and three more. Each clause is marked as met, or names what's missing.",
        seeHow: '/help/#robotics-conformance',
        tryIt: '/demos/robotics/#evidence-pack',
    },
    {
        problem: 'Your robots come from different makers.',
        title: 'Robots from different companies can check each other.',
        body: "Two robots prove who they are before they work together, and anyone can scan a robot's tag to see who owns it. It plugs into ROS 2 and runs on a Raspberry Pi.",
        seeHow: '/help/#robotics-handshake',
        tryIt: '/demos/robotics/#swarm',
    },
];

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
        body: 'Max force, a slower speed near people, allowed zones, and shift windows, carried in a signed credential and checked before the actuator moves. An action must state every value its limits cover, and one that does not say whether a person is near is checked as if one were. A delegated scope can only narrow, never widen, its parent.',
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
        body: 'A robot heartbeats with a signed summary of what it physically did each interval (peak force, peak speed, speed near people, zone breaches) and whether it stayed inside its envelope. It is trusted only while a fresh, in-envelope heartbeat keeps arriving, and only when the heartbeat says its moves were checked against its limits, so trust is earned continuously rather than granted once at the factory. This applies where the verifier asks for that heartbeat.',
        module: 'vouch.profiles.robotics.liveness',
    },
    {
        num: 'viii.',
        title: 'Credential revocation',
        body: 'Retire a single capability, provenance, or identity credential through a status list, or kill a whole robot identity at the DID level when a key is compromised or a robot is captured. The same two-level revocation the rest of Vouch Protocol uses, applied to robots.',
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
        title: 'Post-quantum ready',
        body: 'A robot fielded today runs for decades, longer than classical signatures are expected to stay safe. One call gives a robot credential a post-quantum proof set, an eddsa-jcs-2022 proof and an mldsa44-jcs-2024 proof over the same document. Verification accepts a classical credential or a proof set, so a fleet moves to post-quantum without breaking the credentials already in the field.',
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
                        Know which robot did what, and who allowed it.
                    </h1>
                    <p className="text-ink-soft text-[1.15rem] leading-snug max-w-prose">
                        Robots act in the real world, so a mistake can hurt someone. Vouch Protocol gives
                        each robot an identity it can&apos;t fake, limits it checks before it moves, and a
                        record no one can quietly change. It works offline, and any maker can use it.
                    </p>
                </div>
            </section>

            {/* What it does for you */}
            <section className="border-b border-rule">
                <div className="container-wide py-16">
                    <div className="section-heading">
                        <span className="num">§ I</span>
                        <h2>What it does for you</h2>
                    </div>
                    <p className="text-ink-soft max-w-prose mb-12 leading-relaxed">
                        Start with the problem you know. Each one links to a short guide, and to a demo
                        you can try in your browser.
                    </p>
                    <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-x-10 gap-y-12">
                        {BENEFITS.map((b) => (
                            <div key={b.title} className="border-t border-rule pt-5 flex flex-col">
                                <p className="font-serif italic text-ink-soft text-[1rem] leading-snug mb-3">
                                    {b.problem}
                                </p>
                                <h3 className="font-serif font-semibold text-[1.2rem] leading-snug mb-3 tracking-tight">
                                    {b.title}
                                </h3>
                                <p className="text-ink-soft text-[0.95rem] leading-relaxed mb-4">{b.body}</p>
                                <div className="mt-auto flex flex-wrap gap-x-5 gap-y-2 text-[0.9rem]">
                                    <Link href={b.seeHow} className="text-burgundy no-underline border-b border-burgundy">
                                        See how
                                    </Link>
                                    <Link href={b.tryIt} className="text-burgundy no-underline border-b border-burgundy">
                                        Try it
                                    </Link>
                                </div>
                            </div>
                        ))}
                    </div>
                    <p className="text-ink-soft mt-12 mb-3">More to try in your browser:</p>
                    <div className="flex flex-wrap gap-x-6 gap-y-2 text-[0.95rem]">
                        {[
                            { href: '/demos/robot-identity/', label: 'Tie a robot to its body' },
                            { href: '/demos/robot-handshake/', label: 'Two robots shake hands' },
                            { href: '/demos/stop-order/', label: 'Stop a robot, if you may' },
                            { href: '/demos/position-check/', label: 'Check where a robot says it is' },
                        ].map((d) => (
                            <Link key={d.href} href={d.href} className="text-burgundy no-underline border-b border-burgundy">
                                {d.label}
                            </Link>
                        ))}
                    </div>
                </div>
            </section>

            {/* Capabilities */}
            <section className="border-b border-rule">
                <div className="container-wide py-16">
                    <div className="section-heading">
                        <span className="num">§ II</span>
                        <h2>Every robotics capability, in detail</h2>
                    </div>
                    <p className="text-ink-soft leading-relaxed max-w-prose mb-10">
                        For engineers. Every piece below is built on the same Verifiable Credentials as the
                        rest of Vouch Protocol, so it verifies with the Python, Rust, TypeScript, and Go SDKs.
                        A curated set of calls (verifying a robot credential, identity, conformance,
                        passport, action checks, post-quantum signing, infrastructure access, fused-sensor
                        provenance, wear, bystander consent, embodiment continuity, and a custody chain) is
                        also callable from the C, C++, .NET, JVM, and Swift wrappers.
                    </p>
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
                        <span className="num">§ III</span>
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
                                Gemini Robotics-ER 2
                            </h3>
                            <p className="text-ink-soft leading-relaxed mb-4">
                                Every tool call the model asks for is checked before the robot moves:
                                the tool must be in the robot&apos;s signed grant, the point inside its
                                work area, and the force and speed inside its limits. A risky step waits
                                for a person&apos;s signed approval. A refused call comes back to the
                                model in plain words, so it can plan another step. This is the
                                permission and record layer, alongside the robot&apos;s own safety
                                controller. New in Python 5.0.0 and TypeScript SDK 6.0.0.
                            </p>
                            <span className="font-mono text-burgundy text-[0.72rem] tracking-wider">
                                examples/robotics/gemini_er2_mujoco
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
                        <span className="num">§ IV</span>
                        <h2>Guides and questions</h2>
                    </div>
                    <p className="text-ink-soft leading-relaxed max-w-prose mb-6">
                        Build and verify each capability with the robotics guide, or browse the
                        robotics questions. Both live alongside the rest of Vouch Protocol&apos;s guides and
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
                        <span className="num">§ V</span>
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
