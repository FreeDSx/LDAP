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

namespace FreeDSx\Ldap\Server\Config;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaSourceInterface;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\Server\Config\Stored\EntryLimitSettings;
use FreeDSx\Ldap\Server\Config\Stored\PasswordSettings;
use FreeDSx\Ldap\Server\Config\Stored\ReplicationSettings;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\EntryName;
use FreeDSx\Ldap\Server\PasswordPolicy\PasswordPolicy;
use SensitiveParameter;

use function array_keys;
use function sprintf;

/**
 * The values the server's own entries are first stored with, after which the directory owns them.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class InitialSettings
{
    private ?PasswordPolicy $passwordPolicy;

    /**
     * @var array<string, SchemaSourceInterface>
     */
    private array $schemas = ['nis' => SchemaResource::Nis];

    /**
     * @param ?string $managerPassword Given hashed; a manager without one cannot bind with a password.
     */
    public function __construct(
        #[SensitiveParameter]
        private ?string $managerPassword = null,
        private AuthSettings $auth = new AuthSettings(),
        private PasswordSettings $passwords = new PasswordSettings(),
        private SearchLimitSettings $searchLimits = new SearchLimitSettings(),
        private EntryLimitSettings $entryLimits = new EntryLimitSettings(),
        private ReplicationSettings $replication = new ReplicationSettings(),
        private AccessSettings $access = new AccessSettings(),
    ) {
        $this->passwordPolicy = PasswordPolicy::standard();
    }

    public function getManagerPassword(): ?string
    {
        return $this->managerPassword;
    }

    public function setManagerPassword(
        #[SensitiveParameter]
        ?string $hashedPassword,
    ): self {
        $this->managerPassword = $hashedPassword;

        return $this;
    }

    /**
     * The policy of an entry without one of its own, where null stores none.
     */
    public function getPasswordPolicy(): ?PasswordPolicy
    {
        return $this->passwordPolicy;
    }

    public function setPasswordPolicy(?PasswordPolicy $passwordPolicy): self
    {
        $this->passwordPolicy = $passwordPolicy;

        return $this;
    }

    public function getAuth(): AuthSettings
    {
        return $this->auth;
    }

    public function setAuth(AuthSettings $auth): self
    {
        $this->auth = $auth;

        return $this;
    }

    public function getPasswords(): PasswordSettings
    {
        return $this->passwords;
    }

    public function setPasswords(PasswordSettings $passwords): self
    {
        $this->passwords = $passwords;

        return $this;
    }

    public function getSearchLimits(): SearchLimitSettings
    {
        return $this->searchLimits;
    }

    public function setSearchLimits(SearchLimitSettings $searchLimits): self
    {
        $this->searchLimits = $searchLimits;

        return $this;
    }

    public function getEntryLimits(): EntryLimitSettings
    {
        return $this->entryLimits;
    }

    public function setEntryLimits(EntryLimitSettings $entryLimits): self
    {
        $this->entryLimits = $entryLimits;

        return $this;
    }

    public function getReplication(): ReplicationSettings
    {
        return $this->replication;
    }

    public function setReplication(ReplicationSettings $replication): self
    {
        $this->replication = $replication;

        return $this;
    }

    public function getAccess(): AccessSettings
    {
        return $this->access;
    }

    public function setAccess(AccessSettings $access): self
    {
        $this->access = $access;

        return $this;
    }

    /**
     * @return array<string, SchemaSourceInterface>
     */
    public function getSchemas(): array
    {
        return $this->schemas;
    }

    /**
     * Adds schema definitions of your own, stored together under the name.
     *
     * @throws InvalidArgumentException when the name is empty or already used
     */
    public function addSchema(
        string $name,
        SchemaSourceInterface $source,
    ): self {
        if ($name === '') {
            throw new InvalidArgumentException('A schema must have a name.');
        }
        $used = $this->findSchemaName($name);
        if ($used !== null) {
            throw new InvalidArgumentException(sprintf(
                'The name "%s" is already used. Remove that schema first to replace it.',
                $used,
            ));
        }
        $this->schemas[$name] = $source;

        return $this;
    }

    /**
     * Leaves out the schema added under the name, such as the default "nis".
     *
     * @throws InvalidArgumentException when no schema has the name
     */
    public function removeSchema(string $name): self
    {
        $used = $this->findSchemaName($name);
        if ($used === null) {
            throw new InvalidArgumentException(sprintf(
                'There is no schema named "%s" to remove.',
                $name,
            ));
        }
        unset($this->schemas[$used]);

        return $this;
    }

    private function findSchemaName(string $name): ?string
    {
        $dn = EntryName::toDn(
            $name,
            ConfigDn::Schemas,
        );

        foreach (array_keys($this->schemas) as $used) {
            // A numeric name such as "1" arrives as an integer key.
            $used = (string) $used;
            $usedDn = EntryName::toDn(
                $used,
                ConfigDn::Schemas,
            );

            if ($usedDn->equals($dn)) {
                return $used;
            }
        }

        return null;
    }
}
