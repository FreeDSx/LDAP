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

namespace Tests\Support\FreeDSx\Ldap\Server\Backend\Auth;

use ArrayObject;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\HashCostCeiling;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use SensitiveParameter;

use function count;

/**
 * A password storage service that counts the verifications it is asked for.
 */
final readonly class CountingPasswordStorageService extends PasswordStorageService
{
    /**
     * @var ArrayObject<int, string>
     */
    private ArrayObject $verified;

    public function __construct(PasswordStorage $storage)
    {
        parent::__construct(
            $storage,
            new HashCostCeiling(
                new PasswordHashLimits(),
                $storage,
            ),
        );
        $this->verified = new ArrayObject();
    }

    public function verify(
        #[SensitiveParameter]
        string $plain,
        string $stored,
        ?Dn $owner = null,
    ): bool {
        $this->verified->append($stored);

        return parent::verify(
            $plain,
            $stored,
            $owner,
        );
    }

    public function verifications(): int
    {
        return count($this->verified);
    }
}
