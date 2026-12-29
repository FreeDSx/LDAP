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

namespace FreeDSx\Ldap\Server\Configuration\Directory\Settings;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Bind\Sasl\Scram\ScramMockSecretInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Search\EntryProjection;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Seed\SaslEntry;
use Throwable;

use function strlen;

/**
 * Reads the secret from the shared configuration until it is found, then keeps it, as it is never rotated.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class StoredScramMockSecret implements ScramMockSecretInterface
{
    private ?string $secret = null;

    public function __construct(private readonly ReadEntryInterface $storage) {}

    public function secret(): string
    {
        return $this->secret ??= $this->stored();
    }

    private function stored(): string
    {
        $failure = null;

        try {
            $secret = (string) $this->storage->find(
                ConfigDn::Sasl->dn()->normalize(),
                EntryProjection::unbounded(),
            )?->get(SaslEntry::SECRET)?->firstValue();
        } catch (Throwable $failure) {
            $secret = '';
        }

        if (strlen($secret) === SaslEntry::SECRET_BYTES) {
            return $secret;
        }

        throw new OperationException(
            'SCRAM binds are unavailable until the server holds the shared configuration.',
            ResultCode::UNAVAILABLE,
            $failure,
        );
    }
}
