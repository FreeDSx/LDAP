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

namespace FreeDSx\Ldap\Server\Configuration\Directory;

use FreeDSx\Ldap\Exception\AnswerableExceptionInterface;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessControlReloader;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\SchemaAdoption\SchemaFingerprintStoreInterface;
use FreeDSx\Ldap\Server\Configuration\FollowedConfigurationInterface;

/**
 * Has open connections follow the access rules of the directory, and tells when they can no longer keep their schema.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class FollowedDirectoryConfiguration implements FollowedConfigurationInterface
{
    public function __construct(
        private AccessControlReloader $accessControl,
        private SchemaFingerprintStoreInterface $fingerprints,
    ) {}

    public function adopt(): void
    {
        $this->accessControl->adopt();
    }

    public function revision(): int
    {
        return $this->accessControl->revision();
    }

    public function reread(): void
    {
        $this->accessControl->reread();
    }

    public function isStoredSchema(string $fingerprint): bool
    {
        try {
            $stored = $this->fingerprints->holdSchemaFingerprint();
        } catch (AnswerableExceptionInterface) {
            // Storage that cannot be reached serves no other schema either.
            return true;
        }

        return $stored === null
            || $stored === $fingerprint;
    }
}
