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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Auth\Certificate;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Schema\AttributeTypeSpelling;
use FreeDSx\Ldap\Schema\Definition\AttributeTypeOid;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\AttributeCredentialMapper;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateMappingGuard;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateRefusals;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\MatchingEntrySearch;
use FreeDSx\Ldap\Server\Backend\ReadBackendInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Contract\WriteEntryInterface;
use FreeDSx\Ldap\Server\Config\Stored\CertificateMapping;
use FreeDSx\Ldap\Server\Config\Stored\CertificateName;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\CertificateBuilder;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\Pdo\ThrowawaySqliteDatabase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;
use Tests\Support\FreeDSx\Ldap\Storage\KeyedNamingContexts;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

final class AttributeCredentialMapperTest extends TestCase
{
    use ServerContainerTrait;

    private const ALICE_DN = 'uid=alice,dc=foo,dc=bar';

    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->logger = new RecordingLogger();
    }

    public function test_a_certificate_maps_to_the_entry_holding_its_name(): void
    {
        $mapper = $this->mapperOver([
            self::holder('alice'),
            self::stranger(),
        ]);

        self::assertSame(
            ['dn:' . self::ALICE_DN, []],
            [
                $mapper->map(TestCertificate::Named->certificate())?->toString(),
                $this->logger->events(),
            ],
        );
    }

    public function test_the_entry_holding_the_fingerprint_is_picked_among_several(): void
    {
        $mapper = $this->mapperOver([
            self::holder('bob'),
            self::holder('carol'),
            self::holder(
                'alice',
                TestCertificate::Named->fingerprint(),
            ),
        ]);

        self::assertSame(
            'dn:' . self::ALICE_DN,
            $mapper->map(TestCertificate::Named->certificate())?->toString(),
        );
    }

    /**
     * @param list<Entry> $entries
     */
    #[DataProvider('refusedProvider')]
    public function test_a_certificate_without_a_single_entry_is_refused_with_the_reason(
        array $entries,
        TestCertificate $certificate,
        string $attribute,
        string $reason,
    ): void {
        $mapper = $this->mapperOver(
            $entries,
            $attribute,
        );

        self::assertSame(
            [
                null,
                [$reason],
                [$certificate->fingerprint()],
            ],
            [
                $mapper->map($certificate->certificate()),
                $this->logger->valuesOf(
                    ServerEvent::CertificateRefused,
                    EventContext::REASON,
                ),
                $this->logger->valuesOf(
                    ServerEvent::CertificateRefused,
                    EventContext::FINGERPRINT,
                ),
            ],
        );
    }

    /**
     * @return iterable<string, array{list<Entry>, TestCertificate, string, string}>
     */
    public static function refusedProvider(): iterable
    {
        yield 'no entry with the name' => [
            [self::stranger()],
            TestCertificate::Named,
            'mail',
            'no_match',
        ];
        yield 'a certificate without the name' => [
            [self::holder('alice')],
            TestCertificate::User,
            'mail',
            'no_match',
        ];
        yield 'an address that reads like two' => [
            [self::holder('alice')],
            TestCertificate::Forged,
            'mail',
            'no_match',
        ];
        yield 'several entries, none with the fingerprint' => [
            [
                self::holder('alice'),
                self::holder('bob'),
            ],
            TestCertificate::Named,
            'mail',
            'several_matches',
        ];
        yield 'several entries with the fingerprint' => [
            [
                self::holder(
                    'alice',
                    TestCertificate::Named->fingerprint(),
                ),
                self::holder(
                    'bob',
                    TestCertificate::Named->fingerprint(),
                ),
            ],
            TestCertificate::Named,
            'mail',
            'several_matches',
        ];
        yield 'an attribute that is not in the schema' => [
            [self::holder('alice')],
            TestCertificate::Named,
            'notDefined',
            'unusable_attribute',
        ];
    }

    public function test_any_value_of_the_name_can_match(): void
    {
        $certificate = (new CertificateBuilder())
            ->addToSubject(
                AttributeTypeOid::OID_UID,
                Asn1::utf8String('nobody'),
            )
            ->addToSubject(
                AttributeTypeOid::OID_UID,
                Asn1::utf8String('alice'),
            )
            ->build();
        $mapper = $this->mapperOver(
            [self::holder('alice')],
            'uid',
            CertificateName::UserId,
        );

        self::assertSame(
            'dn:' . self::ALICE_DN,
            $mapper->map($certificate)?->toString(),
        );
    }

    public function test_an_entry_the_server_owns_is_never_mapped_to(): void
    {
        $certificate = (new CertificateBuilder())
            ->addToSubject(
                AttributeTypeOid::OID_CN,
                Asn1::utf8String('owned'),
            )
            ->build();
        $mapper = $this->mapperOver(
            [
                self::named('cn=config'),
                self::named('cn=owned,cn=config'),
                self::named('cn=shared'),
                self::named('cn=owned,cn=shared'),
            ],
            'cn',
            CertificateName::CommonName,
        );

        self::assertSame(
            [null, ['no_match']],
            [
                $mapper->map($certificate),
                $this->logger->valuesOf(
                    ServerEvent::CertificateRefused,
                    EventContext::REASON,
                ),
            ],
        );
    }

    #[DataProvider('spellingProvider')]
    public function test_an_attribute_is_found_by_any_of_its_names_in_a_database(string $attribute): void
    {
        $database = ThrowawaySqliteDatabase::create();

        try {
            $container = KeyedNamingContexts::in(Container::forServer(
                TestServerOptions::forStorage($database->config()),
            ));
            $entries = EntryFixture::allWithUuid(
                self::named('dc=foo,dc=bar'),
                self::holder('alice'),
            );
            foreach ($entries as $entry) {
                $container->get(WriteEntryInterface::class)->store($entry);
            }
            $mapped = $this->mapper(
                $container->get(ReadBackendInterface::class),
                $attribute,
            )->map(TestCertificate::Named->certificate());
        } finally {
            unset($container);
            $database->drop();
        }

        self::assertSame(
            'dn:' . self::ALICE_DN,
            $mapped?->toString(),
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function spellingProvider(): iterable
    {
        yield 'primary name' => ['mail'];
        yield 'alias' => ['rfc822Mailbox'];
        yield 'OID' => ['0.9.2342.19200300.100.1.3'];
    }

    /**
     * @param list<Entry> $entries
     */
    private function mapperOver(
        array $entries,
        string $attribute = 'mail',
        CertificateName $name = CertificateName::Email,
    ): AttributeCredentialMapper {
        $storage = EntryFixture::inMemoryStorage(
            self::named('dc=foo,dc=bar'),
            ...$entries,
        );

        return $this->mapper(
            $this->backendFor($storage),
            $attribute,
            $name,
        );
    }

    private function mapper(
        ReadBackendInterface $backend,
        string $attribute,
        CertificateName $name = CertificateName::Email,
    ): AttributeCredentialMapper {
        $schema = $this->serverOptions()->getSchema();

        return new AttributeCredentialMapper(
            new CertificateMapping(
                $name,
                $attribute,
            ),
            new CertificateMappingGuard($schema),
            new MatchingEntrySearch($backend),
            new AttributeTypeSpelling($schema),
            new CertificateRefusals(new EventLogger(
                $this->logger,
                EventLogPolicy::all(),
            )),
        );
    }

    private static function holder(
        string $uid,
        string ...$fingerprints,
    ): Entry {
        $entry = self::named('uid=' . $uid . ',dc=foo,dc=bar')->set(
            'mail',
            'Alice@Example.com',
        );

        return $fingerprints === []
            ? $entry
            : $entry->set(
                'freeDSxCertificateFingerprint',
                ...$fingerprints,
            );
    }

    private static function stranger(): Entry
    {
        return self::named('uid=bob,dc=foo,dc=bar')->set(
            'mail',
            'bob@example.com',
        );
    }

    private static function named(string $dn): Entry
    {
        $rdn = (new Dn($dn))->getRdn();

        return Entry::fromArray(
            $dn,
            [$rdn->getName() => [$rdn->getValue()]],
        );
    }
}
