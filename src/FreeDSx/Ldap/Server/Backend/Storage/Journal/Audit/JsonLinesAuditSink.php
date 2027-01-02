<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Server\Backend\Storage\Journal\Audit;

use FreeDSx\Ldap\Server\Backend\Storage\Journal\Change\ChangeRecord;
use FreeDSx\Ldap\Server\System\Files\AppendOnlyFile;

/**
 * Appends each record as one JSON line, redacting the pre-image; appends are lock-guarded for multi-process safety.
 *
 * Envelope fields (dn, entry_uuid, authz_id, timestamps) are plain UTF-8; pre_image values are base64 and must be
 * decoded by a consumer.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class JsonLinesAuditSink implements AuditSinkInterface
{
    /**
     * @param AuditRedaction $redaction The attributes to leave out besides the secret ones.
     */
    public function __construct(
        private AppendOnlyFile $file,
        private AuditRedaction $redaction = new AuditRedaction(),
    ) {}

    public function write(ChangeRecord $record): void
    {
        $data = $record->toArray();

        // Redact at the export boundary, then base64 every value: pre_image is the only
        // binary-capable field, so uniform encoding keeps the record valid JSON with one value shape.
        if ($record->change->preImage !== null) {
            $data['pre_image'] = $this->encodeValues(
                $this->redaction->apply($record->change->preImage),
            );
        }

        $line = json_encode(
            $data,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE,
        ) . "\n";

        $this->file->append($line);
    }

    /**
     * Base64-encodes every attribute value so a binary value (e.g. a certificate) is captured
     * faithfully rather than aborting the encode and dropping the record.
     *
     * @param array<string, list<string>> $attributes
     * @return array<string, list<string>>
     */
    private function encodeValues(array $attributes): array
    {
        return array_map(
            static fn(array $values): array => array_map(
                base64_encode(...),
                $values,
            ),
            $attributes,
        );
    }
}
