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
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Asn1\Type\SequenceType;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Protocol\Decoder\Control\VlvControlDecoder;
use FreeDSx\Ldap\Protocol\Decoder\DecodeContext;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Protocol\EncodedControlTrait;
use Tests\Support\FreeDSx\Ldap\Protocol\TrailingComponentTrait;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class VlvControlDecoderTest extends TestCase
{
    use EncodedControlTrait;
    use ServerContainerTrait;
    use TrailingComponentTrait;

    private VlvControlDecoder $subject;

    private DecodeContext $context;

    protected function setUp(): void
    {
        $this->subject = $this->fromContainer(VlvControlDecoder::class);
        $this->context = new DecodeContext();
    }

    public function testItDecodesAnOffsetTarget(): void
    {
        self::assertEquals(
            new VlvControl(
                before: 2,
                after: 5,
                offset: 10,
                count: 0,
            ),
            $this->subject->decode(
                self::encodedControl(
                    Control::OID_VLV,
                    Asn1::sequence(
                        Asn1::integer(2),
                        Asn1::integer(5),
                        Asn1::context(
                            0,
                            Asn1::sequence(
                                Asn1::integer(10),
                                Asn1::integer(0),
                            ),
                        ),
                    ),
                ),
                $this->context,
            )->setValue(null),
        );
    }

    public function testItDecodesAnAssertionTarget(): void
    {
        self::assertEquals(
            new VlvControl(
                before: 2,
                after: 5,
                assertion: 'Smith',
            ),
            $this->subject->decode(
                self::encodedControl(
                    Control::OID_VLV,
                    Asn1::sequence(
                        Asn1::integer(2),
                        Asn1::integer(5),
                        Asn1::context(
                            1,
                            Asn1::octetString('Smith'),
                        ),
                    ),
                ),
                $this->context,
            )->setValue(null),
        );
    }

    public function testItDecodesTheContextId(): void
    {
        $control = $this->subject->decode(
            self::encodedControl(
                Control::OID_VLV,
                Asn1::sequence(
                    Asn1::integer(2),
                    Asn1::integer(5),
                    Asn1::context(
                        1,
                        Asn1::octetString('Smith'),
                    ),
                    Asn1::octetString('ctx'),
                ),
            ),
            $this->context,
        );

        self::assertInstanceOf(
            VlvControl::class,
            $control,
        );
        self::assertSame(
            'ctx',
            $control->getContextId(),
        );
    }

    #[DataProvider('trailingComponents')]
    public function testItIgnoresATrailingComponent(
        SequenceType $value,
        VlvControl $expected,
    ): void {
        self::assertEquals(
            $expected,
            $this->subject->decode(
                self::encodedControl(
                    Control::OID_VLV,
                    $value,
                ),
                $this->context,
            )->setValue(null),
        );
    }

    /**
     * @return iterable<string, array{SequenceType, VlvControl}>
     */
    public static function trailingComponents(): iterable
    {
        $withoutContextId = new VlvControl(
            before: 2,
            after: 5,
            offset: 10,
            count: 0,
        );

        yield 'after the context ID' => [
            self::withTrailingComponent(Asn1::sequence(
                Asn1::integer(2),
                Asn1::integer(5),
                self::byOffset(),
                Asn1::octetString('ctx'),
            )),
            new VlvControl(
                before: 2,
                after: 5,
                offset: 10,
                count: 0,
                contextId: 'ctx',
            ),
        ];
        yield 'in place of the context ID' => [
            self::withTrailingComponent(self::request(
                Asn1::integer(2),
                Asn1::integer(5),
                self::byOffset(),
            )),
            $withoutContextId,
        ];
        yield 'an integer in place of the context ID' => [
            Asn1::sequence(
                Asn1::integer(2),
                Asn1::integer(5),
                self::byOffset(),
                Asn1::integer(1),
            ),
            $withoutContextId,
        ];
        yield 'an application-class string in place of the context ID' => [
            Asn1::sequence(
                Asn1::integer(2),
                Asn1::integer(5),
                self::byOffset(),
                Asn1::application(
                    10,
                    Asn1::octetString('ctx'),
                ),
            ),
            $withoutContextId,
        ];
        yield 'inside the offset target' => [
            self::request(
                Asn1::integer(2),
                Asn1::integer(5),
                Asn1::context(
                    0,
                    self::withTrailingComponent(Asn1::sequence(
                        Asn1::integer(10),
                        Asn1::integer(0),
                    )),
                ),
            ),
            $withoutContextId,
        ];
    }

    public function testItRefusesAContextIdInTheConstructedForm(): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('The VLV request value contains an unexpected ASN1 type.');

        $this->subject->decode(
            Asn1::sequence(
                Asn1::octetString(Control::OID_VLV),
                Asn1::boolean(false),
                Asn1::octetString("\x30\x12\x02\x01\x02\x02\x01\x05\x81\x03Smi\x24\x05\x04\x03ctx"),
            ),
            $this->context,
        );
    }

    public function testItReencodesADecodedControlUnchanged(): void
    {
        $encoder = new LdapEncoder();
        $original = (new VlvControl(
            before: 2,
            after: 5,
            assertion: 'Smith',
            contextId: 'ctx',
        ))->setCriticality(true);

        self::assertSame(
            $encoder->encode($original->toAsn1()),
            $encoder->encode($this->subject->decode(
                $original->toAsn1(),
                $this->context,
            )->toAsn1()),
        );
    }

    #[DataProvider('wideFields')]
    #[RequiresPhpExtension('gmp')]
    public function testItRefusesAFieldWiderThanAnInteger(
        SequenceType $value,
        string $message,
    ): void {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage($message);

        $this->subject->decode(
            self::encodedControl(
                Control::OID_VLV,
                $value,
            ),
            $this->context,
        );
    }

    /**
     * @return iterable<string, array{SequenceType, string}>
     */
    public static function wideFields(): iterable
    {
        $wide = '18446744073709551616';

        yield 'before count' => [
            self::request(
                Asn1::integer($wide),
                Asn1::integer(5),
                self::byOffset(),
            ),
            'The VLV request before count is not an integer.',
        ];
        yield 'after count' => [
            self::request(
                Asn1::integer(2),
                Asn1::integer($wide),
                self::byOffset(),
            ),
            'The VLV request after count is not an integer.',
        ];
        yield 'offset' => [
            self::request(
                Asn1::integer(2),
                Asn1::integer(5),
                Asn1::context(
                    0,
                    Asn1::sequence(
                        Asn1::integer($wide),
                        Asn1::integer(0),
                    ),
                ),
            ),
            'The VLV request offset is not an integer.',
        ];
        yield 'content count' => [
            self::request(
                Asn1::integer(2),
                Asn1::integer(5),
                Asn1::context(
                    0,
                    Asn1::sequence(
                        Asn1::integer(1),
                        Asn1::integer($wide),
                    ),
                ),
            ),
            'The VLV request content count is not an integer.',
        ];
    }

    /**
     * @param AbstractType<mixed> $value
     */
    #[DataProvider('malformedValues')]
    public function testItRefusesAMalformedValue(AbstractType $value): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('The VLV request value contains an unexpected ASN1 type.');

        $this->subject->decode(
            self::encodedControl(
                Control::OID_VLV,
                $value,
            ),
            $this->context,
        );
    }

    /**
     * @return iterable<string, array{AbstractType<mixed>}>
     */
    public static function malformedValues(): iterable
    {
        yield 'a value that is not a sequence' => [Asn1::octetString('foo')];
        yield 'a request without a target' => [Asn1::sequence(
            Asn1::integer(2),
            Asn1::integer(5),
        )];
        yield 'a before count that is not an integer' => [self::request(
            Asn1::octetString('2'),
            Asn1::integer(5),
            self::byOffset(),
        )];
        yield 'a before count that is enumerated' => [self::request(
            Asn1::enumerated(2),
            Asn1::integer(5),
            self::byOffset(),
        )];
        yield 'an after count that is not an integer' => [self::request(
            Asn1::integer(2),
            Asn1::octetString('5'),
            self::byOffset(),
        )];
        yield 'a target that is not context specific' => [self::request(
            Asn1::integer(2),
            Asn1::integer(5),
            Asn1::octetString('Smith'),
        )];
        yield 'a target choice the draft does not define' => [self::request(
            Asn1::integer(2),
            Asn1::integer(5),
            Asn1::context(
                2,
                Asn1::octetString('Smith'),
            ),
        )];
        yield 'an offset target in the primitive form' => [self::request(
            Asn1::integer(2),
            Asn1::integer(5),
            Asn1::context(
                0,
                Asn1::octetString("\x02\x01\x0a\x02\x01\x00"),
            ),
        )];
        yield 'an offset target holding one integer' => [self::request(
            Asn1::integer(2),
            Asn1::integer(5),
            Asn1::context(
                0,
                Asn1::sequence(Asn1::integer(10)),
            ),
        )];
        yield 'an offset target holding a string' => [self::request(
            Asn1::integer(2),
            Asn1::integer(5),
            Asn1::context(
                0,
                Asn1::sequence(
                    Asn1::octetString('10'),
                    Asn1::integer(0),
                ),
            ),
        )];
        yield 'an assertion target in the constructed form' => [self::request(
            Asn1::integer(2),
            Asn1::integer(5),
            Asn1::context(
                1,
                Asn1::sequence(
                    Asn1::octetString('sn'),
                    Asn1::octetString('Smith'),
                ),
            ),
        )];
    }

    /**
     * @param AbstractType<mixed> $before
     * @param AbstractType<mixed> $after
     * @param AbstractType<mixed> $target
     */
    private static function request(
        AbstractType $before,
        AbstractType $after,
        AbstractType $target,
    ): SequenceType {
        return Asn1::sequence(
            $before,
            $after,
            $target,
        );
    }

    private static function byOffset(): SequenceType
    {
        return Asn1::context(
            0,
            Asn1::sequence(
                Asn1::integer(10),
                Asn1::integer(0),
            ),
        );
    }
}
