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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Decoder\Request;

use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Protocol\Decoder\DecodeContext;
use FreeDSx\Ldap\Protocol\Decoder\Request\ValuelessExtendedRequestDecoder;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ValuelessExtendedRequestDecoderTest extends TestCase
{
    private ValuelessExtendedRequestDecoder $subject;

    protected function setUp(): void
    {
        $this->subject = new ValuelessExtendedRequestDecoder(ExtendedRequest::OID_WHOAMI);
    }

    public function testItDecodesTheRequestSentWithoutAValue(): void
    {
        $request = $this->subject->decode(
            null,
            new DecodeContext(),
        );

        self::assertSame(
            [
                ExtendedRequest::OID_WHOAMI,
                null,
            ],
            [
                $request->getName(),
                $request->getValue(),
            ],
        );
    }

    #[DataProvider('values')]
    public function testItRefusesTheRequestSentWithAValue(string $value): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('The extended request takes no value.');

        $this->subject->decode(
            $value,
            new DecodeContext(),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function values(): array
    {
        return [
            'a value' => ['foo'],
            'an empty value' => [''],
        ];
    }
}
