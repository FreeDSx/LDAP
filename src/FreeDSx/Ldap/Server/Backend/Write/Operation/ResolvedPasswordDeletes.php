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

namespace FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;

/**
 * A modify with its userPassword deletes resolved up to any change holding a cleartext value that verified as no password.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ResolvedPasswordDeletes
{
    public function __construct(
        public UpdateCommand $command,
        private int|string|null $refusedGuess = null,
    ) {}

    public function refusedGuessAt(int|string $changeKey): bool
    {
        return $this->refusedGuess === $changeKey;
    }
}
