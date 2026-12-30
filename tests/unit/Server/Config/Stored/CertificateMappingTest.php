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

namespace Tests\Unit\FreeDSx\Ldap\Server\Config\Stored;

use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Server\Config\Stored\CertificateMapping;
use FreeDSx\Ldap\Server\Config\Stored\CertificateName;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CertificateMappingTest extends TestCase
{
    #[DataProvider('refusedAttributeProvider')]
    public function test_an_attribute_that_is_malformed_or_has_options_is_refused(string $attribute): void
    {
        $this->expectException(InvalidArgumentException::class);

        new CertificateMapping(
            CertificateName::Email,
            $attribute,
        );
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function refusedAttributeProvider(): iterable
    {
        yield 'empty' => [''];
        yield 'malformed' => ['ma il'];
        yield 'with an option' => ['mail;lang-en'];
    }
}
