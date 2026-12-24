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

namespace FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage;

/**
 * The storage service for each scheme, each with its own cost ceiling, selected by a policy's scheme.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class PasswordStorageServices
{
    /**
     * @param array<string, PasswordStorageService> $byScheme Keyed by PasswordStorageScheme->value.
     */
    public function __construct(
        private PasswordStorageService $default,
        private array $byScheme,
    ) {}

    /**
     * The server-wide default service.
     */
    public function default(): PasswordStorageService
    {
        return $this->default;
    }

    /**
     * The service for a scheme, or the default when the scheme is unset or unmapped.
     */
    public function forScheme(?PasswordStorageScheme $scheme): PasswordStorageService
    {
        if ($scheme === null) {
            return $this->default;
        }

        return $this->byScheme[$scheme->value] ?? $this->default;
    }
}
