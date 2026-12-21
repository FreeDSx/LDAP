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

namespace Tests\Support\FreeDSx\Ldap\Protocol;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Bind\Sasl\Scram\ScramMockSecretInterface;

final readonly class FixedScramMockSecret implements ScramMockSecretInterface
{
    public function __construct(private ?string $secret = '0123456789abcdef0123456789abcdef') {}

    public function secret(): string
    {
        return $this->secret ?? throw new OperationException(
            'No secret is held.',
            ResultCode::UNAVAILABLE,
        );
    }
}
