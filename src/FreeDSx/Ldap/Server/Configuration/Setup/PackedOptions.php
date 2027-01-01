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

namespace FreeDSx\Ldap\Server\Configuration\Setup;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ServerOptions;

use function array_push;
use function end;
use function explode;
use function get_debug_type;
use function implode;
use function is_array;
use function is_object;
use function ltrim;
use function serialize;
use function sprintf;
use function str_contains;
use function str_starts_with;
use function unserialize;

/**
 * Turns the options into text for another process, and refuses objects that only a setup file can make there.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PackedOptions
{
    /**
     * @throws RuntimeException when a setting holds an object of the user's own
     */
    public static function pack(ServerOptions|ProxyOptions $options): string
    {
        $ownObjects = self::ownObjectsIn(
            $options,
            '',
        );
        if ($ownObjects !== []) {
            throw new RuntimeException(sprintf(
                'With several workers, a setup file must set the objects of these settings: %s.',
                implode(
                    ', ',
                    $ownObjects,
                ),
            ));
        }

        return serialize($options);
    }

    /**
     * @throws RuntimeException when the text holds no options
     */
    public static function unpack(string $text): ServerOptions|ProxyOptions
    {
        $options = unserialize($text);

        return $options instanceof ServerOptions || $options instanceof ProxyOptions
            ? $options
            : throw new RuntimeException('The options for a worker cannot be read.');
    }

    /**
     * @return list<string> Each setting that holds such an object, with its type.
     */
    private static function ownObjectsIn(
        mixed $value,
        string $setting,
    ): array {
        if (is_object($value) && !self::isShipped($value)) {
            return [sprintf(
                '%s (%s)',
                $setting,
                get_debug_type($value),
            )];
        }

        $found = [];
        foreach (self::partsOf($value) as $name => $part) {
            array_push(
                $found,
                ...self::ownObjectsIn(
                    $part,
                    ltrim(
                        "$setting.$name",
                        '.',
                    ),
                ),
            );
        }

        return $found;
    }

    private static function isShipped(object $object): bool
    {
        $isInNamespace = str_starts_with(
            $object::class,
            'FreeDSx\\',
        );

        // An anonymous class is named after its parent class or an interface.
        return $isInNamespace && !str_contains(
            $object::class,
            '@anonymous',
        );
    }

    /**
     * @return array<array-key, mixed>
     */
    private static function partsOf(mixed $value): array
    {
        if (is_array($value)) {
            return $value;
        }
        if (!is_object($value)) {
            return [];
        }

        $parts = [];
        foreach ((array) $value as $name => $part) {
            // The name of a private property follows that of its class and a null byte.
            $words = explode(
                "\0",
                (string) $name,
            );
            $parts[end($words)] = $part;
        }

        return $parts;
    }
}
