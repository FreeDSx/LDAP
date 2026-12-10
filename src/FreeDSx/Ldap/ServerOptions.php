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

namespace FreeDSx\Ldap;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\SchemaParseException;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\BindNameResolverInterface;
use FreeDSx\Ldap\Server\Backend\Auth\ExternalCredentialMapperInterface;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Journal\ChangeJournalConfig;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Subject\SubjectMatcherInterface;
use FreeDSx\Ldap\Server\Config\DatabaseConfig;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Config\PasswordConfig;
use FreeDSx\Ldap\Server\Config\Replication\ConsumerConfig;
use FreeDSx\Ldap\Server\Config\ReplicationConfig;
use FreeDSx\Ldap\Server\Config\RunnerConfig;
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\Server\Config\SearchLimitsConfig;
use FreeDSx\Ldap\Server\Configuration\ConfigReloaderInterface;
use SensitiveParameter;

/**
 * @api
 */
final class ServerOptions implements ServerListenerOptionsInterface
{
    use ServerListenerOptionsTrait;

    public const SASL_PLAIN = 'PLAIN';

    public const SASL_CRAM_MD5 = 'CRAM-MD5';

    public const SASL_EXTERNAL = 'EXTERNAL';

    public const SASL_SCRAM_SHA_1 = 'SCRAM-SHA-1';

    public const SASL_SCRAM_SHA_1_PLUS = 'SCRAM-SHA-1-PLUS';

    public const SASL_SCRAM_SHA_224 = 'SCRAM-SHA-224';

    public const SASL_SCRAM_SHA_224_PLUS = 'SCRAM-SHA-224-PLUS';

    public const SASL_SCRAM_SHA_256 = 'SCRAM-SHA-256';

    public const SASL_SCRAM_SHA_256_PLUS = 'SCRAM-SHA-256-PLUS';

    public const SASL_SCRAM_SHA_384 = 'SCRAM-SHA-384';

    public const SASL_SCRAM_SHA_384_PLUS = 'SCRAM-SHA-384-PLUS';

    public const SASL_SCRAM_SHA_512 = 'SCRAM-SHA-512';

    public const SASL_SCRAM_SHA_512_PLUS = 'SCRAM-SHA-512-PLUS';

    public const SASL_SCRAM_SHA3_512 = 'SCRAM-SHA3-512';

    public const SASL_SCRAM_SHA3_512_PLUS = 'SCRAM-SHA3-512-PLUS';

    private const SUPPORTED_SASL_MECHANISMS = [
        self::SASL_PLAIN,
        self::SASL_CRAM_MD5,
        self::SASL_EXTERNAL,
        self::SASL_SCRAM_SHA_1,
        self::SASL_SCRAM_SHA_1_PLUS,
        self::SASL_SCRAM_SHA_224,
        self::SASL_SCRAM_SHA_224_PLUS,
        self::SASL_SCRAM_SHA_256,
        self::SASL_SCRAM_SHA_256_PLUS,
        self::SASL_SCRAM_SHA_384,
        self::SASL_SCRAM_SHA_384_PLUS,
        self::SASL_SCRAM_SHA_512,
        self::SASL_SCRAM_SHA_512_PLUS,
        self::SASL_SCRAM_SHA3_512,
        self::SASL_SCRAM_SHA3_512_PLUS,
    ];

    private ?string $dseAltServer = null;

    private string $dseVendorName = 'FreeDSx';

    private ?string $dseVendorVersion = null;

    private ?PasswordAuthenticatableInterface $passwordAuthenticator = null;

    private ?string $managerPassword = null;

    private ?SubjectMatcherInterface $administrators = null;

    private ?BindNameResolverInterface $identityResolver = null;

    private ?ExternalCredentialMapperInterface $externalCredentialMapper = null;

    private ?AclRules $aclRules = null;

    /**
     * Memoized secure default, rebuilt when the administrator subject changes so it never goes stale.
     */
    private ?AclRules $defaultAclRules = null;

    private ?ChangeJournalConfig $changeJournalConfig = null;

    private ?ConfigReloaderInterface $configReloader = null;

    /**
     * @var string[]
     */
    private array $saslMechanisms = [];

    /**
     * @param DatabaseConfig $databaseConfig The directory database and where it is stored.
     * @param NetworkConfig $networkConfig Listener and TLS settings; defaults to a plaintext listener on 0.0.0.0:389.
     * @param SchemaConfig $schemaConfig Schema sources and validation; defaults to the schemas this package ships.
     * @param ReplicationConfig $replicationConfig Replication role; defaults to playing none.
     * @param PasswordConfig $passwordConfig How passwords are governed and stored; defaults to enforcing no policy.
     * @param SearchLimitsConfig $searchLimitsConfig The caps on searches; defaults to 1000 entries in 120 seconds.
     */
    public function __construct(
        private DatabaseConfig $databaseConfig,
        private NetworkConfig $networkConfig = new NetworkConfig(),
        private RunnerConfig $runnerConfig = new RunnerConfig(),
        private SchemaConfig $schemaConfig = new SchemaConfig(),
        private ReplicationConfig $replicationConfig = new ReplicationConfig(),
        private PasswordConfig $passwordConfig = new PasswordConfig(),
        private SearchLimitsConfig $searchLimitsConfig = new SearchLimitsConfig(),
    ) {}

    /**
     * A reloader's clone gets sections of its own, leaving the running options as they were on a refused reload.
     */
    public function __clone()
    {
        $this->databaseConfig = clone $this->databaseConfig;
        $this->networkConfig = clone $this->networkConfig;
        $this->runnerConfig = clone $this->runnerConfig;
        $this->schemaConfig = clone $this->schemaConfig;
        $this->replicationConfig = clone $this->replicationConfig;
        $this->passwordConfig = clone $this->passwordConfig;
        $this->searchLimitsConfig = clone $this->searchLimitsConfig;
    }

    public function getDseAltServer(): ?string
    {
        return $this->dseAltServer;
    }

    public function setDseAltServer(?string $dseAlServer): self
    {
        $this->dseAltServer = $dseAlServer;

        return $this;
    }

    public function getDseVendorName(): string
    {
        return $this->dseVendorName;
    }

    public function setDseVendorName(string $dseVendorName): self
    {
        $this->dseVendorName = $dseVendorName;

        return $this;
    }

    public function getDseVendorVersion(): ?string
    {
        return $this->dseVendorVersion;
    }

    public function setDseVendorVersion(?string $dseVendorVersion): self
    {
        $this->dseVendorVersion = $dseVendorVersion;

        return $this;
    }

    public function getDatabaseConfig(): DatabaseConfig
    {
        return $this->databaseConfig;
    }

    public function setDatabaseConfig(DatabaseConfig $databaseConfig): self
    {
        $this->databaseConfig = $databaseConfig;

        return $this;
    }

    public function getPasswordAuthenticator(): ?PasswordAuthenticatableInterface
    {
        return $this->passwordAuthenticator;
    }

    public function setPasswordAuthenticator(?PasswordAuthenticatableInterface $passwordAuthenticator): self
    {
        $this->passwordAuthenticator = $passwordAuthenticator;

        return $this;
    }

    public function getManagerPassword(): ?string
    {
        return $this->managerPassword;
    }

    /**
     * The hashed password the manager entry in cn=config is first stored with, after which the directory owns it.
     */
    public function setManagerPassword(
        #[SensitiveParameter]
        ?string $hashedPassword,
    ): self {
        $this->managerPassword = $hashedPassword;

        return $this;
    }

    public function getAdministrators(): ?SubjectMatcherInterface
    {
        return $this->administrators;
    }

    /**
     * The directory-resident administrator subject (a DN or group) granted password-reset and privileged-op rights.
     */
    public function setAdministrators(?SubjectMatcherInterface $administrators): self
    {
        $this->administrators = $administrators;
        // Drop any memoized secure default so it is rebuilt with the new administrator instead of a stale one.
        $this->defaultAclRules = null;

        return $this;
    }

    /**
     * The resolver tried after a bind name fails to resolve as a DN, by default an attribute search on `uid`.
     */
    public function getIdentityResolver(): BindNameResolverInterface
    {
        return $this->identityResolver ??= new AttributeSearchBindNameResolver();
    }

    public function setIdentityResolver(BindNameResolverInterface $identityResolver): self
    {
        $this->identityResolver = $identityResolver;

        return $this;
    }

    public function getExternalCredentialMapper(): ?ExternalCredentialMapperInterface
    {
        return $this->externalCredentialMapper;
    }

    /**
     * Custom cert->identity policy for SASL EXTERNAL (e.g. map a SAN/UPN or rewrite the DN); null uses the subject DN.
     */
    public function setExternalCredentialMapper(?ExternalCredentialMapperInterface $externalCredentialMapper): self
    {
        $this->externalCredentialMapper = $externalCredentialMapper;

        return $this;
    }

    public function getSchemaConfig(): SchemaConfig
    {
        return $this->schemaConfig;
    }

    public function setSchemaConfig(SchemaConfig $schemaConfig): self
    {
        $this->schemaConfig = $schemaConfig;

        return $this;
    }

    /**
     * The schema every configured source resolves to; read once and reused.
     *
     * @throws SchemaParseException
     */
    public function getSchema(): Schema
    {
        return $this->schemaConfig->resolve();
    }

    public function getSchemaValidationMode(): SchemaValidationMode
    {
        return $this->schemaConfig->getValidationMode();
    }

    public function setAclRules(AclRules $aclRules): self
    {
        $this->aclRules = $aclRules;

        return $this;
    }

    public function getAclRules(): AclRules
    {
        return $this->aclRules ?? ($this->defaultAclRules ??= AclRules::secureDefault($this->administrators)
            ->withSubschemaAccess(Subject::authenticated()));
    }

    public function getPasswordConfig(): PasswordConfig
    {
        return $this->passwordConfig;
    }

    public function setPasswordConfig(PasswordConfig $passwordConfig): self
    {
        $this->passwordConfig = $passwordConfig;

        return $this;
    }

    /**
     * @return string[]
     */
    public function getSaslMechanisms(): array
    {
        return $this->saslMechanisms;
    }

    public function setSaslMechanisms(string ...$mechanisms): self
    {
        foreach ($mechanisms as $mechanism) {
            if (!in_array($mechanism, self::SUPPORTED_SASL_MECHANISMS, true)) {
                throw new InvalidArgumentException(sprintf(
                    'The SASL mechanism "%s" is not supported. Supported mechanisms: %s.',
                    $mechanism,
                    implode(', ', self::SUPPORTED_SASL_MECHANISMS),
                ));
            }
        }

        $this->saslMechanisms = array_values($mechanisms);

        return $this;
    }

    /**
     * The journal settings for recording changes, or null when nothing is recorded.
     *
     * A configured provider records regardless, since it streams from the journal.
     */
    public function getChangeJournalConfig(): ?ChangeJournalConfig
    {
        if ($this->changeJournalConfig !== null) {
            return $this->changeJournalConfig;
        }

        return $this->getReplicationConfig()->isProvider()
            ? $this->changeJournalConfig = new ChangeJournalConfig()
            : null;
    }

    public function setChangeJournalConfig(ChangeJournalConfig $changeJournalConfig): self
    {
        $this->changeJournalConfig = $changeJournalConfig;

        return $this;
    }

    /**
     * A server playing no replication role holds one with both roles empty.
     */
    public function getReplicationConfig(): ReplicationConfig
    {
        return $this->replicationConfig;
    }

    public function setReplicationConfig(ReplicationConfig $replicationConfig): self
    {
        $this->replicationConfig = $replicationConfig;

        return $this;
    }

    /**
     * The upstream this server mirrors, or null when it mirrors nothing.
     */
    public function getConsumerConfig(): ?ConsumerConfig
    {
        return $this->getReplicationConfig()
            ->getConsumer();
    }

    /**
     * Whether this server refuses client writes, which today follows from mirroring an upstream.
     */
    public function isReadOnly(): bool
    {
        return $this->getConsumerConfig() !== null;
    }

    public function getSearchLimitsConfig(): SearchLimitsConfig
    {
        return $this->searchLimitsConfig;
    }

    public function setSearchLimitsConfig(SearchLimitsConfig $searchLimitsConfig): self
    {
        $this->searchLimitsConfig = $searchLimitsConfig;

        return $this;
    }

    public function getConfigReloader(): ?ConfigReloaderInterface
    {
        return $this->configReloader;
    }

    public function setConfigReloader(?ConfigReloaderInterface $configReloader): self
    {
        $this->configReloader = $configReloader;

        return $this;
    }
}
