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

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\Certificate\CertificateMappingGuard;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class CertificateMappingGuardTest extends TestCase
{
    private CertificateMappingGuard $subject;

    protected function setUp(): void
    {
        $this->subject = new CertificateMappingGuard(TestServerOptions::defaults()->getSchema());
    }

    #[DataProvider('unusableAttributeProvider')]
    public function test_a_mapping_to_an_attribute_no_entry_can_be_found_by_is_refused(string $attribute): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->assertUsable(self::holding(
            ConfigDn::Auth->value,
            'email=' . $attribute,
        ));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unusableAttributeProvider(): iterable
    {
        yield 'not in the schema' => ['notDefined'];
        yield 'confidential' => ['userPassword'];
        yield 'without an equality rule' => ['jpegPhoto'];
    }

    #[DataProvider('acceptedEntryProvider')]
    public function test_any_other_entry_is_accepted(Entry $entry): void
    {
        $this->expectNotToPerformAssertions();

        $this->subject->assertUsable($entry);
    }

    /**
     * @return iterable<string, array{Entry}>
     */
    public static function acceptedEntryProvider(): iterable
    {
        yield 'a mapping to an attribute with an equality rule' => [
            self::holding(
                ConfigDn::Auth->value,
                'email=mail',
            ),
        ];
        yield 'no mapping' => [Entry::fromArray(ConfigDn::Auth->value)];
        yield 'an entry that is not the auth settings' => [
            self::holding(
                'cn=user,dc=foo,dc=bar',
                'email=notDefined',
            ),
        ];
    }

    private static function holding(
        string $dn,
        string $mapping,
    ): Entry {
        return Entry::fromArray(
            $dn,
            ['freeDSxAuthCertificateMapping' => [$mapping]],
        );
    }
}
