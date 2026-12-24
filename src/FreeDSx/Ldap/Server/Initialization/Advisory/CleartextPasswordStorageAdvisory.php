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

namespace FreeDSx\Ldap\Server\Initialization\Advisory;

use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageScheme;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Initialization\AdvisoryInterface;
use FreeDSx\Ldap\Server\Initialization\InitializationWarning;

/**
 * Cleartext storage keeps passwords readable to anyone who reaches the backend, so warn when it is the configured scheme.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class CleartextPasswordStorageAdvisory implements AdvisoryInterface
{
    public function __construct(private PasswordStorage $storage) {}

    public function warnings(): array
    {
        if ($this->storage->getScheme() !== PasswordStorageScheme::Clear) {
            return [];
        }

        return [InitializationWarning::cleartextPasswordStorage()];
    }
}
