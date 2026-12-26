/**
 * The shapes of the generated reference data in ../_data. The files are
 * written by scripts/reference/*.py; never edit them by hand.
 */

export interface PolicyRefusal {
    value: unknown;
    message: string;
}

export interface PolicyKey {
    key: string;
    pointer: string;
    section: string;
    description: string;
    type: string;
    allowed: string;
    default?: unknown;
    defaults?: Record<string, unknown>;
    example?: unknown;
    snippet?: unknown;
    refusals: PolicyRefusal[];
}

export interface PolicyData {
    source: string;
    schemaId: string;
    description: string;
    sections: { name: string; description: string }[];
    formats: { name: string; description: string }[];
    keys: PolicyKey[];
}

export interface CliOption {
    name: string;
    flags: string[];
    positional: boolean;
    help: string;
    useWhen?: string;
    required: boolean;
    repeatable: boolean;
    takesValue: boolean;
    default?: unknown;
    choices?: string[];
}

export interface CliExample {
    command: string;
    says: string;
    runs: boolean;
}

export interface CliCommand {
    path: string;
    summary: string;
    description: string;
    usage: string;
    group: boolean;
    source: string;
    options: CliOption[];
    examples: CliExample[];
}

export interface CliData {
    program: string;
    description: string;
    usage: string;
    globalOptions: CliOption[];
    commands: CliCommand[];
}

export interface SidecarRoute {
    path: string;
    method: string;
    summary: string;
    description: string;
    auth: boolean;
    consent: boolean;
    request?: {
        required?: string[];
        properties?: Record<string, { type?: string | string[]; description?: string; minimum?: number }>;
    } | null;
    responses: { status: string; description: string }[];
    examples: { name: string; status: number; curl: string }[];
}

export interface SidecarData {
    openapi: string;
    base: string;
    version: string;
    routes: SidecarRoute[];
    commonRefusals: { status: number; message: string }[];
}

export interface RefusalReason {
    reason: string;
    meaning: string;
    fix: string;
    help?: string | null;
    /** The fixed code of this reason, when it has one (see refusals/codes.ts). */
    code?: string | null;
    sources: string[];
}

export interface RefusalData {
    groups: { id: string; title: string; description: string; reasons: RefusalReason[] }[];
}

export interface SdkMember {
    signature: string;
    summary: string;
}

export interface SdkType {
    name: string;
    kind: string;
    summary: string;
    file: string;
    members: SdkMember[];
}

export interface SdkLanguage {
    id: string;
    name: string;
    package: string;
    version: string;
    install: string;
    registry: string;
    source: string;
    types: SdkType[];
    memberCount: number;
    undocumented: number;
}

export interface SdkData {
    languages: SdkLanguage[];
}
