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

namespace Tests\Support\FreeDSx\Ldap\Seed;

use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use InvalidArgumentException;

use function base64_encode;
use function count;
use function pack;
use function sha1;
use function sprintf;

/**
 * The userPassword each seeded person stores, drawn from a pool holding one stored value per cleartext.
 */
final readonly class SeedPasswords
{
    /**
     * Distinct passwords the pool holds, which keeps seeding to a few hashes under a slow scheme.
     */
    public const POOL_SIZE = 16;

    /**
     * @param list<string> $pool The stored value for each cleartext slot.
     */
    private function __construct(private array $pool) {}

    /**
     * Each slot salted {SSHA}, which needs no server to hash it.
     */
    public static function salted(): self
    {
        $pool = [];

        for ($slot = 0; $slot < self::POOL_SIZE; $slot++) {
            $pool[] = self::saltedSha($slot);
        }

        return new self($pool);
    }

    /**
     * Each slot hashed as the server stores a new password.
     */
    public static function hashedBy(PasswordStorageService $storage): self
    {
        $pool = [];

        for ($slot = 0; $slot < self::POOL_SIZE; $slot++) {
            $pool[] = $storage->encode(self::cleartext($slot));
        }

        return new self($pool);
    }

    /**
     * Each slot as another server stored it, in slot order.
     *
     * @param list<string> $pool
     *
     * @throws InvalidArgumentException when the pool does not hold one value per slot.
     */
    public static function fromStored(array $pool): self
    {
        if (count($pool) !== self::POOL_SIZE) {
            throw new InvalidArgumentException(sprintf(
                'Expected %d stored passwords, got %d.',
                self::POOL_SIZE,
                count($pool),
            ));
        }

        return new self($pool);
    }

    /**
     * The cleartext the seeded person's stored password hashes, for a client binding as them.
     */
    public static function cleartext(int $i): string
    {
        return 'password-' . ($i % self::POOL_SIZE);
    }

    public function stored(int $i): string
    {
        return $this->pool[$i % self::POOL_SIZE];
    }

    private static function saltedSha(int $slot): string
    {
        $salt = pack(
            'N',
            $slot,
        );
        $digest = sha1(
            self::cleartext($slot) . $salt,
            true,
        );

        return '{SSHA}' . base64_encode($digest . $salt);
    }
}
