import { readArtifactFileBytes } from "./ArtifactFileRange.js";
import {
  BINARY_PLIST_HEADER_BYTES,
  endsInsideBinaryPlistMagic,
  hasBinaryPlistHeaderPrefix,
} from "../domain/apple/appleArchiveFormat.js";
import {
  hasEvtxHeader,
  EVTX_FILE_HEADER_BYTES,
} from "../domain/evtxArchive/evtxArchiveFormat.js";
import { hasHermesBytecodeHeader } from "../domain/javascript/hermesBytecode.js";
import {
  LABVIEW_RSRC_HEADER_BYTES,
  startsWithLabviewRsrcMagic,
} from "../domain/labview/labviewArtifact.js";
import { BAML_HEADER_BYTES, hasBamlHeader } from "../domain/managed/baml.js";
import {
  hasSqliteHeader,
  SQLITE_DATABASE_HEADER_BYTES,
} from "../domain/sqliteFormat.js";
import { truncatedInput } from "../domain/parseFailure.js";
import {
  hasWindowsShortcutHeader,
  SHELL_LINK_HEADER_BYTES,
} from "../domain/windows/windowsShortcutHeader.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import { artifactParseFailure, malformedArtifact } from "../resources/index.js";
import {
  PositionalArtifactReader,
  type PositionalArtifactEntries,
} from "./PositionalArtifactReader.js";

const headers = {
  plist: {
    label: "Binary property list",
    bytes: BINARY_PLIST_HEADER_BYTES,
    matches: (prefix: Uint8Array, fileSize: number) =>
      hasBinaryPlistHeaderPrefix(prefix) ||
      endsInsideBinaryPlistMagic(prefix, fileSize),
    malformed: "Binary property list header signature does not match",
    required: `Binary property list header needs ${String(BINARY_PLIST_HEADER_BYTES)} bytes`,
  },
  evtx: {
    label: "EVTX event log",
    bytes: EVTX_FILE_HEADER_BYTES,
    matches: hasEvtxHeader,
    malformed: "EVTX file header signature does not match",
    required: `EVTX file header needs ${String(EVTX_FILE_HEADER_BYTES)} bytes`,
  },
  sqlite: {
    label: "SQLite database",
    bytes: SQLITE_DATABASE_HEADER_BYTES,
    matches: (prefix: Uint8Array) => hasSqliteHeader(prefix),
    malformed: "SQLite database header magic does not match",
    required: `SQLite database header needs ${String(SQLITE_DATABASE_HEADER_BYTES)} bytes`,
  },
  baml: {
    label: "BAML",
    bytes: BAML_HEADER_BYTES,
    matches: hasBamlHeader,
    malformed: "BAML header signature does not match",
    required: `BAML header needs ${String(BAML_HEADER_BYTES)} bytes`,
  },
  "labview-rsrc": {
    label: "LabVIEW RSRC",
    bytes: LABVIEW_RSRC_HEADER_BYTES,
    matches: (prefix: Uint8Array) => startsWithLabviewRsrcMagic(prefix),
    malformed: "LabVIEW RSRC header magic does not match",
    required: `LabVIEW RSRC header needs ${String(LABVIEW_RSRC_HEADER_BYTES)} bytes`,
  },
  "hermes-bytecode": {
    label: "Hermes bytecode",
    bytes: 12,
    matches: hasHermesBytecodeHeader,
    malformed: "Hermes bytecode magic does not match",
    required:
      "Hermes bytecode header needs its 8-byte magic and 4-byte version",
  },
  "windows-shortcut": {
    label: "Windows shortcut",
    bytes: SHELL_LINK_HEADER_BYTES,
    matches: hasWindowsShortcutHeader,
    malformed: "Windows shortcut header magic does not match",
    required: `ShellLinkHeader needs ${String(SHELL_LINK_HEADER_BYTES)} bytes`,
  },
} as const;

export class HeaderOnlyArtifactReader extends PositionalArtifactReader<never> {
  constructor(
    path: string,
    override readonly format: keyof typeof headers,
    admitted?: StableRegularFileDescriptor,
  ) {
    super(path, headers[format].label, admitted);
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<never>> {
    const { handle, initial } = await this.verifyCarrier(signal);
    const header = headers[this.format];
    const available = Math.min(initial.size, header.bytes);
    const prefix = await readArtifactFileBytes(
      this.format,
      handle,
      0,
      available,
      initial.size,
      signal,
    );
    if (!header.matches(prefix, initial.size))
      throw malformedArtifact(this.format, header.malformed);
    if (available < header.bytes)
      throw artifactParseFailure(
        truncatedInput(
          this.format,
          `${header.required}; the file holds ${String(initial.size)}`,
          {
            offset: 0,
            field: "header",
            extent: { availableBytes: available, requiredBytes: header.bytes },
          },
        ),
        signal,
      );
    return { entries: [], coverage: { status: "complete", limitations: [] } };
  }
}
