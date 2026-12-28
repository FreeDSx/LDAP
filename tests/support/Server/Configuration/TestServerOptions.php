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

namespace Tests\Support\FreeDSx\Ldap\Server\Configuration;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Schema\SchemaResource;
use FreeDSx\Ldap\Schema\SchemaSourceInterface;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\InitialSettings;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\Replication\NodeId;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\SaslMechanism;
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\Server\Config\Storage\InMemoryStorageConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Storage\StorageConfigInterface;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\StoredAccessRule;
use FreeDSx\Ldap\Server\Config\Stored\AuthSettings;
use FreeDSx\Ldap\ServerOptions;

use function array_map;
use function array_values;

/**
 * Configuration presets for tests, so the container is the only thing assembling services.
 */
final class TestServerOptions
{
    /**
     * The naming contexts the shared fixtures place their entries in.
     */
    public const NAMING_CONTEXTS = [
        'dc=example,dc=com',
        'dc=foo,dc=bar',
        'o=acme',
        'o=big',
        'o=example',
        'o=other',
        'o=small',
        'o=top',
    ];

    /**
     * What a test asserting on storage or filter semantics wants, rather than on schema enforcement.
     */
    public static function unvalidatedCore(): ServerOptions
    {
        return self::unvalidated(SchemaResource::Core);
    }

    /**
     * Core definitions enforced at the given mode, for a test asserting on schema enforcement itself.
     */
    public static function validatedCore(SchemaValidationMode $mode): ServerOptions
    {
        return self::validated(
            $mode,
            SchemaResource::Core,
        );
    }

    /**
     * The given definitions enforced at the given mode, merged in order.
     */
    public static function validated(
        SchemaValidationMode $mode,
        SchemaSourceInterface ...$sources,
    ): ServerOptions {
        return self::validatedOn(
            self::transientStorage(),
            $mode,
            ...$sources,
        );
    }

    /**
     * A transient database whose writes are held to the given definitions at the given mode.
     */
    public static function validatedSqlite(
        SchemaValidationMode $mode,
        SchemaSourceInterface ...$sources,
    ): ServerOptions {
        return self::validatedOn(
            PdoConfig::forSqlite(':memory:'),
            $mode,
            ...$sources,
        );
    }

    /**
     * Sources merge in order, so a later one may build on an earlier one.
     */
    public static function unvalidated(SchemaSourceInterface ...$sources): ServerOptions
    {
        return new ServerOptions(
            self::database(self::transientStorage()),
            schemaConfig: self::unvalidatedCoreSchema()
                ->setSources(...$sources),
            initialSettings: self::withoutPolicy(),
        );
    }

    /**
     * A transient database, which is what a storage test wants unless it needs one that outlives the connection.
     */
    public static function sqlite(): ServerOptions
    {
        return self::forStorage(PdoConfig::forSqlite(':memory:'));
    }

    /**
     * Stock options without a password policy on transient storage, for a test that cares about none of them.
     */
    public static function defaults(): ServerOptions
    {
        return new ServerOptions(
            self::database(self::transientStorage()),
            initialSettings: self::withoutPolicy(),
        );
    }

    /**
     * Stock options whose manager is first stored with the given hash.
     */
    public static function withManagerPassword(string $hash): ServerOptions
    {
        return self::defaults()
            ->setInitialSettings(self::withoutPolicy()->setManagerPassword($hash));
    }

    /**
     * Stock options allowing the given SASL mechanisms.
     */
    public static function withSaslMechanisms(SaslMechanism ...$mechanisms): ServerOptions
    {
        return self::defaults()
            ->setInitialSettings(self::withoutPolicy()->setAuth(new AuthSettings(
                saslMechanisms: array_values($mechanisms),
            )));
    }

    /**
     * Stock options on a content synchronization provider.
     */
    public static function provider(): ServerOptions
    {
        return self::defaults()->setReplicationConfig(self::providerRole());
    }

    /**
     * Adds access rules to the ones the options already store on the first start.
     */
    public static function addRules(
        ServerOptions $options,
        AccessRule ...$rules,
    ): void {
        $settings = $options->getInitialSettings();
        $access = $settings->getAccess();

        $settings->setAccess($access->withRules(
            ...$access->getRules(),
            ...array_map(
                static fn(AccessRule $rule): StoredAccessRule => $rule->toStored(),
                array_values($rules),
            ),
        ));
    }

    public static function providerRole(): ReplicationConfig
    {
        return ReplicationConfig::forProvider(new NodeId('provider'));
    }

    /**
     * A replica of an upstream it never reaches, for a test that only needs the role.
     */
    public static function replicaRole(): ReplicationConfig
    {
        return ReplicationConfig::forReplica(
            new NodeId('replica'),
            new ConsumerConfig(new ClientOptions()),
        );
    }

    /**
     * The given storage on a replica, for a test of how a replica stores what it is sent.
     */
    public static function replicaOn(StorageConfigInterface $storageConfig): ServerOptions
    {
        return self::forStorage($storageConfig)->setReplicationConfig(ReplicationConfig::forReplica(
            new NodeId('replica'),
            (new ConsumerConfig(new ClientOptions()))->setRequireUpstreamConfidentiality(false),
        ));
    }

    /**
     * What a test wants when it asserts on something other than storage; nothing outlives the test.
     */
    public static function transientStorage(): StorageConfigInterface
    {
        return new InMemoryStorageConfig();
    }

    /**
     * The database every test server holds, on the given storage.
     */
    public static function database(StorageConfigInterface $storageConfig): DatabaseConfig
    {
        return new DatabaseConfig(
            $storageConfig,
            self::NAMING_CONTEXTS,
        );
    }

    /**
     * The given storage, for a test that has to configure the adapter itself.
     */
    public static function forStorage(StorageConfigInterface $storageConfig): ServerOptions
    {
        return new ServerOptions(
            self::database($storageConfig),
            schemaConfig: self::unvalidatedCoreSchema(),
            initialSettings: self::withoutPolicy(),
        );
    }

    /**
     * Stock options hashing at the lowest work factor, for a password test that does not assert on hashing cost.
     */
    public static function cheaplyHashed(): ServerOptions
    {
        return new ServerOptions(
            self::database(self::transientStorage()),
            schemaConfig: self::unvalidatedCoreSchema(),
            passwordConfig: new PasswordConfig(storage: self::cheapHashing()),
            initialSettings: self::withoutPolicy(),
        );
    }

    /**
     * No default password policy, for a test whose passwords are short or whose failed binds should not wait.
     */
    public static function withoutPolicy(): InitialSettings
    {
        return (new InitialSettings())->setPasswordPolicy(null);
    }

    /**
     * The least work argon2id accepts, since hashing at the production factor dominates the runtime of a password test.
     */
    public static function cheapHashing(): PasswordStorage
    {
        return PasswordStorage::argon2id(
            memoryKiB: 8,
            passes: 1,
        );
    }

    private static function validatedOn(
        StorageConfigInterface $storageConfig,
        SchemaValidationMode $mode,
        SchemaSourceInterface ...$sources,
    ): ServerOptions {
        return new ServerOptions(
            self::database($storageConfig),
            schemaConfig: (new SchemaConfig())
                ->setSources(...$sources)
                ->setValidationMode($mode),
            initialSettings: self::withoutPolicy(),
        );
    }

    private static function unvalidatedCoreSchema(): SchemaConfig
    {
        return (new SchemaConfig())
            ->setSources(SchemaResource::Core)
            ->setValidationMode(SchemaValidationMode::Off);
    }
}
