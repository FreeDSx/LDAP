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

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\ProxyOptions;
use FreeDSx\Ldap\ServerOptions;
use Generator;
use UnitEnum;

use function array_keys;
use function end;
use function explode;
use function get_debug_type;
use function is_array;
use function is_object;
use function iterator_to_array;
use function ltrim;
use function method_exists;
use function serialize;
use function sprintf;
use function str_contains;
use function str_starts_with;
use function unserialize;

/**
 * The options as text for another process, taken before a setup file adds the objects that only it can make there.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class PackedOptions
{
    /**
     * Each setting that holds an object of the user's own, with its type.
     *
     * @var list<string>
     */
    public readonly array $ownObjects;

    private readonly string $text;

    /**
     * @var array<string, mixed>
     */
    private array $settled = [];

    public function __construct(ServerOptions|ProxyOptions $options)
    {
        $ownObjects = [];
        foreach (self::valuesOf($options) as $setting => $value) {
            if (is_object($value)) {
                $ownObjects[] = sprintf(
                    '%s (%s)',
                    $setting,
                    get_debug_type($value),
                );
            }
        }
        $this->ownObjects = $ownObjects;
        // PHP may refuse to turn an object of the user's own into text.
        $this->text = $ownObjects === []
            ? serialize($options)
            : '';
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

    public function toText(): string
    {
        return $this->text;
    }

    /**
     * Remembers the options once the setup file has run.
     */
    public function settle(ServerOptions|ProxyOptions $options): void
    {
        $this->settled = iterator_to_array(self::valuesOf($options));
    }

    /**
     * @return list<string> Each setting that has changed since the setup file ran, without the parts of a changed one.
     */
    public function changedIn(ServerOptions|ProxyOptions $options): array
    {
        $values = iterator_to_array(self::valuesOf($options));
        $changed = [];
        foreach (array_keys($values + $this->settled) as $setting) {
            $isChanged = ($values[$setting] ?? null) !== ($this->settled[$setting] ?? null);
            if ($isChanged && !self::isPartOfAny($setting, $changed)) {
                $changed[] = $setting;
            }
        }

        return $changed;
    }

    /**
     * @param list<string> $settings
     */
    private static function isPartOfAny(
        string $setting,
        array $settings,
    ): bool {
        foreach ($settings as $whole) {
            if (str_starts_with($setting, "$whole.")) {
                return true;
            }
        }

        return false;
    }

    /**
     * Each setting by its path ahead of its parts, with an object of ours given by its class and an array by its keys.
     *
     * @return Generator<string, mixed>
     */
    private static function valuesOf(
        mixed $value,
        string $setting = '',
    ): Generator {
        if (!self::hasParts($value)) {
            yield $setting => match (true) {
                $value instanceof Dn => $value->toString(),
                $value instanceof UnitEnum => $value->name,
                default => $value,
            };

            return;
        }
        yield $setting => is_array($value)
            ? array_keys($value)
            : $value::class;

        foreach (self::partsOf($value) as $name => $part) {
            if (!$part instanceof self) {
                yield from self::valuesOf(
                    $part,
                    ltrim(
                        "$setting.$name",
                        '.',
                    ),
                );
            }
        }
    }

    /**
     * @phpstan-assert-if-true =object|array<array-key, mixed> $value
     */
    private static function hasParts(mixed $value): bool
    {
        // A DN also keeps its parts once anything has asked for them.
        if (!is_object($value) || $value instanceof Dn || $value instanceof UnitEnum) {
            return is_array($value);
        }

        return self::isShipped($value);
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
     * @param object|array<array-key, mixed> $value
     * @return array<array-key, mixed>
     */
    private static function partsOf(object|array $value): array
    {
        if (is_array($value)) {
            return $value;
        }
        // Leaves out what an object only keeps for itself.
        $hasOwnParts = method_exists(
            $value,
            '__serialize',
        );
        $properties = $hasOwnParts
            ? (array) $value->__serialize()
            : (array) $value;

        $parts = [];
        foreach ($properties as $name => $part) {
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
