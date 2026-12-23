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

namespace FreeDSx\Ldap\Sync\Consumer\Credential\Nonce;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Schema\Definition\ObjectClassOid;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\RowLockableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\ReadEntryInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\TransactionalWriteInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigContextBuilder;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Utility\Uuid;
use SensitiveParameter;

use function random_bytes;

/**
 * Keeps the nonces in an entry of the replica's own configuration, which every task of the replica shares.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class NodeNonceStore
{
    public const OBJECT_CLASS = 'freeDSxNodeCredential';

    public const CURRENT = 'freeDSxNodeCredentialCurrent';

    public const PENDING = 'freeDSxNodeCredentialPending';

    private const NONCE_BYTES = 32;

    public function __construct(
        private ReadEntryInterface $reader,
        private WriteEntryInterface $writer,
        private TransactionalWriteInterface $transaction,
        private RowLockableInterface $locks,
    ) {}

    public function read(): NodeNonces
    {
        return self::noncesOf($this->stored());
    }

    /**
     * The nonce being changed to, creating one when no change is under way.
     */
    public function pending(): string
    {
        return $this->transaction->atomic(function (): string {
            $stored = $this->storedForUpdate();
            $pending = self::noncesOf($stored)->pending;

            if ($pending !== null) {
                return $pending;
            }

            $nonce = random_bytes(self::NONCE_BYTES);
            $this->writer->store(($stored ?? self::created())->set(
                self::PENDING,
                $nonce,
            ));

            return $nonce;
        });
    }

    /**
     * Makes the pending nonce the current one.
     *
     * @return bool False when it is no longer pending, as after another task promoted it.
     */
    public function promote(
        #[SensitiveParameter]
        string $nonce,
    ): bool {
        return $this->transaction->atomic(function () use ($nonce): bool {
            $stored = $this->storedForUpdate();

            if ($stored === null || self::noncesOf($stored)->pending !== $nonce) {
                return false;
            }

            $this->writer->store($stored
                ->set(
                    self::CURRENT,
                    $nonce,
                )
                ->reset(self::PENDING));

            return true;
        });
    }

    /**
     * Locked before it is read, as a read from before another task's write would undo it.
     */
    private function storedForUpdate(): ?Entry
    {
        $this->locks->lockForWrite([ConfigDn::NodeCredential->dn()->normalize()]);

        return $this->stored();
    }

    private function stored(): ?Entry
    {
        return $this->reader->find(ConfigDn::NodeCredential->dn()->normalize());
    }

    private static function noncesOf(?Entry $stored): NodeNonces
    {
        return new NodeNonces(
            $stored?->get(self::CURRENT)?->firstValue(),
            $stored?->get(self::PENDING)?->firstValue(),
        );
    }

    private static function created(): Entry
    {
        return Entry::fromArray(
            ConfigDn::NodeCredential->value,
            [
                'objectClass' => [
                    ObjectClassOid::NAME_TOP,
                    ConfigContextBuilder::OBJECT_CLASS,
                    self::OBJECT_CLASS,
                ],
                'cn' => [ConfigDn::NodeCredential->dn()->getRdn()->getValue()],
                AttributeTypeOid::NAME_ENTRY_UUID => [Uuid::v4()],
            ],
        );
    }
}
