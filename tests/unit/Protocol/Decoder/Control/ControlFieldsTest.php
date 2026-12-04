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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Decoder\Control;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Asn1\Type\SequenceType;
use FreeDSx\Ldap\Control\PagingControl;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Protocol\Decoder\Control\ControlFields;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Protocol\TrailingComponentTrait;

final class ControlFieldsTest extends TestCase
{
    use TrailingComponentTrait;

    public function testItReadsTheTypeCriticalityAndValue(): void
    {
        self::assertEquals(
            new ControlFields(
                '1.2.3',
                true,
                'foo',
            ),
            ControlFields::of(Asn1::sequence(
                Asn1::octetString('1.2.3'),
                Asn1::boolean(true),
                Asn1::octetString('foo'),
            )),
        );
    }

    public function testItReadsTheValueWhenTheCriticalityIsAbsent(): void
    {
        self::assertEquals(
            new ControlFields(
                '1.2.3',
                false,
                'foo',
            ),
            ControlFields::of(Asn1::sequence(
                Asn1::octetString('1.2.3'),
                Asn1::octetString('foo'),
            )),
        );
    }

    public function testItReadsAControlWithNoValue(): void
    {
        self::assertEquals(
            new ControlFields(
                '1.2.3',
                false,
                null,
            ),
            ControlFields::of(Asn1::sequence(Asn1::octetString('1.2.3'))),
        );
    }

    public function testItIgnoresATrailingComponentItDoesNotRecognize(): void
    {
        self::assertEquals(
            new ControlFields(
                '1.2.3',
                true,
                'foo',
            ),
            ControlFields::of(self::withTrailingComponent(Asn1::sequence(
                Asn1::octetString('1.2.3'),
                Asn1::boolean(true),
                Asn1::octetString('foo'),
            ))),
        );
    }

    public function testItRefusesAControlWithoutATypeOid(): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('The received control is malformed. The control type OID is missing.');

        ControlFields::of(Asn1::sequence(Asn1::boolean(true)));
    }

    #[DataProvider('misorderedFields')]
    public function testItRefusesACriticalityOrValueThatRepeatsOrIsOutOfOrder(SequenceType $control): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('The received control is malformed. A criticality or value repeats or is out of order.');

        ControlFields::of($control);
    }

    /**
     * @return array<string, array{SequenceType}>
     */
    public static function misorderedFields(): array
    {
        return [
            'a second criticality' => [
                Asn1::sequence(
                    Asn1::octetString('1.2.3'),
                    Asn1::boolean(true),
                    Asn1::boolean(false),
                ),
            ],
            'a criticality after the value' => [
                Asn1::sequence(
                    Asn1::octetString('1.2.3'),
                    Asn1::octetString('foo'),
                    Asn1::boolean(true),
                ),
            ],
            'a second value' => [
                Asn1::sequence(
                    Asn1::octetString('1.2.3'),
                    Asn1::octetString('foo'),
                    Asn1::octetString('bar'),
                ),
            ],
        ];
    }

    public function testItSetsTheReceivedFieldsOnADecodedControl(): void
    {
        $control = (new ControlFields(
            '1.2.3',
            true,
            'foo',
        ))->applyTo(new PagingControl(10));

        self::assertSame(
            ['1.2.3', true, 'foo', 10],
            [
                $control->getTypeOid(),
                $control->getCriticality(),
                $control->getValue(),
                $control->getSize(),
            ],
        );
    }
}
