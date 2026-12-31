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

namespace FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption;

/**
 * Keeps the fingerprint of the stored schema beside the entries written under it.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
interface SchemaFingerprintStoreInterface
{
    /**
     * Reads the fingerprint and keeps it from changing until the transaction ends.
     *
     * @return ?string null until a server first starts on the storage
     */
    public function holdSchemaFingerprint(): ?string;

    /**
     * Waits for every write that holds the fingerprint, and keeps others out until the transaction ends.
     */
    public function lockSchemaFingerprint(): void;

    public function recordSchemaFingerprint(string $fingerprint): void;
}
