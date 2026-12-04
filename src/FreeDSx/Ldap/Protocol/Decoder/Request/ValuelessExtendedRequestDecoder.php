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

namespace FreeDSx\Ldap\Protocol\Decoder\Request;

use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Protocol\Decoder\DecodeContext;

/**
 * Decodes an extended request whose definition has no value, refusing one sent with a value.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ValuelessExtendedRequestDecoder extends ExtendedRequestValueDecoder
{
    public function __construct(private string $oid) {}

    public function decode(
        ?string $value,
        DecodeContext $context,
    ): ExtendedRequest {
        if ($value !== null) {
            throw new ProtocolException('The extended request takes no value.');
        }

        return new ExtendedRequest($this->oid);
    }
}
